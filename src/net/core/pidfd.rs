//! A Unix-domain peer's pidfd (`SO_PEERPIDFD`): the landing pad of its fetch and what is read through it.

use crate::errno::{self, Errno};
use crate::fd::owned_from_raw;
use std::fmt;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::sync::Arc;

/// How many peers' pidfds a server fetches at once. A fetch installs a descriptor in the process's table that stays
/// open until its completion is handled, and a burst of accepts would otherwise open one for each connection.
pub(crate) const PIDFD_FETCHES: u32 = 32;

tn_bitflags! {
    /// What a server reads of the process of each Unix-domain peer (`ServerConfig::unix_peerpidfd`).
    pub struct PeerProcessMask: u32 {
        /// The number that pidfs gives it ([`PeerProcess::id`]).
        ID = 0x001;
        /// The id of its cgroup ([`PeerProcess::cgroup`]).
        CGROUP = 0x002;
        /// Its cgroup namespace ([`PeerProcess::cgroup_ns`]).
        CGROUP_NS = 0x004;
        /// Its IPC namespace ([`PeerProcess::ipc_ns`]).
        IPC_NS = 0x008;
        /// Its mount namespace ([`PeerProcess::mnt_ns`]).
        MNT_NS = 0x010;
        /// Its network namespace ([`PeerProcess::net_ns`]).
        NET_NS = 0x020;
        /// Its PID namespace ([`PeerProcess::pid_ns`]).
        PID_NS = 0x040;
        /// The PID namespace of the children that it makes ([`PeerProcess::pid_for_children_ns`]).
        PID_FOR_CHILDREN_NS = 0x080;
        /// Its time namespace ([`PeerProcess::time_ns`]).
        TIME_NS = 0x100;
        /// The time namespace of the children that it makes ([`PeerProcess::time_for_children_ns`]).
        TIME_FOR_CHILDREN_NS = 0x200;
        /// Its user namespace ([`PeerProcess::user_ns`]).
        USER_NS = 0x400;
        /// Its UTS namespace ([`PeerProcess::uts_ns`]).
        UTS_NS = 0x800;
    }
}

/// The namespaces that a pidfd opens, in the order of [`NAMESPACES`].
#[derive(Clone, Copy)]
enum Kind {
    Cgroup,
    Ipc,
    Mnt,
    Net,
    Pid,
    PidForChildren,
    Time,
    TimeForChildren,
    User,
    Uts,
}

/// The bit of each namespace, the request that opens it (`include/uapi/linux/pidfd.h`) and its name under
/// `/proc/<pid>/ns`.
const NAMESPACES: [(PeerProcessMask, libc::Ioctl, &str); 10] = [
    (PeerProcessMask::CGROUP_NS, libc::PIDFD_GET_CGROUP_NAMESPACE, "cgroup"),
    (PeerProcessMask::IPC_NS, libc::PIDFD_GET_IPC_NAMESPACE, "ipc"),
    (PeerProcessMask::MNT_NS, libc::PIDFD_GET_MNT_NAMESPACE, "mnt"),
    (PeerProcessMask::NET_NS, libc::PIDFD_GET_NET_NAMESPACE, "net"),
    (PeerProcessMask::PID_NS, libc::PIDFD_GET_PID_NAMESPACE, "pid"),
    (
        PeerProcessMask::PID_FOR_CHILDREN_NS,
        libc::PIDFD_GET_PID_FOR_CHILDREN_NAMESPACE,
        "pid_for_children",
    ),
    (PeerProcessMask::TIME_NS, libc::PIDFD_GET_TIME_NAMESPACE, "time"),
    (
        PeerProcessMask::TIME_FOR_CHILDREN_NS,
        libc::PIDFD_GET_TIME_FOR_CHILDREN_NAMESPACE,
        "time_for_children",
    ),
    (PeerProcessMask::USER_NS, libc::PIDFD_GET_USER_NAMESPACE, "user"),
    (PeerProcessMask::UTS_NS, libc::PIDFD_GET_UTS_NAMESPACE, "uts"),
];

/// The process on the other end of a Unix-domain socket, read through its pidfd (`SO_PEERPIDFD`).
///
/// The pidfd names the process that called `connect(2)`, as [`PeerCred`](crate::net::core::PeerCred) does. The server
/// reads the fields that `ServerConfig::unix_peerpidfd` asks for when it accepts the connection, and the process may
/// move afterwards.
///
/// A field is `Err` where it was not read. It is `ENODATA` where the server did not ask for the field. It is `ESRCH`
/// for the namespaces of a process whose first thread has exited, even where its other threads still run, and for the
/// cgroup of a process that has been reaped (`pidfd_ioctl` and `pidfd_info` in `fs/pidfs.c`). A connection outlives
/// such a process where another process holds its socket. It is `EACCES` for a namespace that the access rules of
/// `ptrace(2)` keep from the server, and `EREMOTE` for the cgroup of a process outside the server's PID namespace and
/// those beneath it. A peer whose namespace is `Err` must be treated as one from another namespace.
#[derive(Clone)]
pub struct PeerProcess {
    asked: PeerProcessMask,
    id: errno::Result<u64>,
    cgroup: errno::Result<u64>,
    namespaces: [errno::Result<PeerNamespace>; NAMESPACES.len()],
    own: Arc<OwnNamespaces>,
}

/// A namespace of a peer's process.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerNamespace {
    /// Its inode number, as `/proc/<pid>/ns` shows it. The kernel gives the number to a new namespace once this one is
    /// gone.
    pub inode: u64,
    /// Whether it is the namespace that the server itself was in when it was built.
    pub own: bool,
}

impl PeerProcess {
    /// The number that pidfs gives the process (`pidfs_add_pid` in `fs/pidfs.c`). The kernel gives it to no other
    /// process until the system restarts, and it is read of a process that has exited as well.
    pub fn id(&self) -> errno::Result<u64> {
        self.id
    }

    /// The id of its cgroup in the unified hierarchy, which is the inode number of that cgroup's directory.
    pub fn cgroup(&self) -> errno::Result<u64> {
        self.cgroup
    }

    /// Its cgroup namespace.
    pub fn cgroup_ns(&self) -> errno::Result<PeerNamespace> {
        self.namespaces[Kind::Cgroup as usize]
    }

    /// Its IPC namespace.
    pub fn ipc_ns(&self) -> errno::Result<PeerNamespace> {
        self.namespaces[Kind::Ipc as usize]
    }

    /// Its mount namespace.
    pub fn mnt_ns(&self) -> errno::Result<PeerNamespace> {
        self.namespaces[Kind::Mnt as usize]
    }

    /// Its network namespace.
    pub fn net_ns(&self) -> errno::Result<PeerNamespace> {
        self.namespaces[Kind::Net as usize]
    }

    /// Its PID namespace.
    pub fn pid_ns(&self) -> errno::Result<PeerNamespace> {
        self.namespaces[Kind::Pid as usize]
    }

    /// The PID namespace of the children that it makes.
    pub fn pid_for_children_ns(&self) -> errno::Result<PeerNamespace> {
        self.namespaces[Kind::PidForChildren as usize]
    }

    /// Its time namespace.
    pub fn time_ns(&self) -> errno::Result<PeerNamespace> {
        self.namespaces[Kind::Time as usize]
    }

    /// The time namespace of the children that it makes.
    pub fn time_for_children_ns(&self) -> errno::Result<PeerNamespace> {
        self.namespaces[Kind::TimeForChildren as usize]
    }

    /// Its user namespace.
    pub fn user_ns(&self) -> errno::Result<PeerNamespace> {
        self.namespaces[Kind::User as usize]
    }

    /// Its UTS namespace.
    pub fn uts_ns(&self) -> errno::Result<PeerNamespace> {
        self.namespaces[Kind::Uts as usize]
    }

    /// Read the fields of `mask` of the process again. The process is found by its number, so the server must have
    /// asked for [`PeerProcessMask::ID`], and the answer holds the number as well.
    ///
    /// The call makes its system calls on the calling thread. It opens one descriptor while it runs, and one more
    /// for each namespace in turn. A system call filter must let `open_by_handle_at(2)` through.
    ///
    /// # Errors
    ///
    /// `ENODATA` where the server did not ask for the number. `ESTALE` once the process has been reaped, and for a
    /// process outside the server's PID namespace and those beneath it (`pidfs_ino_get_pid` in `fs/pidfs.c`). A peer
    /// that cannot be read again must be treated as one from another namespace.
    pub fn reread(&self, mask: PeerProcessMask) -> errno::Result<PeerProcess> {
        let pidfd = open_by_number(self.id?)?;
        Ok(read_process(pidfd.as_fd(), mask | PeerProcessMask::ID, &self.own))
    }
}

impl fmt::Debug for PeerProcess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = f.debug_struct("PeerProcess");
        if self.asked.contains(PeerProcessMask::ID) {
            out.field("id", &self.id);
        }
        if self.asked.contains(PeerProcessMask::CGROUP) {
            out.field("cgroup", &self.cgroup);
        }
        for (namespace, (bit, _, name)) in self.namespaces.iter().zip(NAMESPACES) {
            if self.asked.contains(bit) {
                out.field(name, namespace);
            }
        }
        out.finish()
    }
}

/// The landing pad of a `SO_PEERPIDFD` fetch.
///
/// The kernel installs the pidfd in this process and writes its number here (`sk_getsockopt` in `net/core/sock.c`), so
/// the pad owns the descriptor it names and closes it when dropped. A fetch whose completion is never dispatched then
/// leaks nothing.
pub(crate) struct PidfdPad(Box<libc::c_int>);

impl PidfdPad {
    pub(crate) fn new() -> PidfdPad {
        PidfdPad(Box::new(-1))
    }

    /// The address the kernel writes to, stable until the pad is dropped.
    pub(crate) fn addr(&mut self) -> u64 {
        std::ptr::addr_of_mut!(*self.0) as u64
    }

    /// The descriptor that the kernel installed, if it installed one.
    pub(crate) fn take(&mut self) -> Option<OwnedFd> {
        let fd = std::mem::replace(&mut *self.0, -1);
        // SAFETY: the kernel writes a number here only for a descriptor it installs for this fetch, and the reset
        // above hands it out once.
        (fd >= 0).then(|| unsafe { owned_from_raw(fd) })
    }
}

impl Drop for PidfdPad {
    fn drop(&mut self) {
        drop(self.take());
    }
}

/// The inode number of each namespace that a server's process is in, in the order of [`NAMESPACES`], or `None` for one
/// that could not be read.
#[derive(Debug, Default)]
pub(crate) struct OwnNamespaces([Option<u64>; NAMESPACES.len()]);

/// The namespaces of the process that `pidfd` names, which is the server's own, or what the kernel refuses of the
/// fields that `mask` asks for.
pub(crate) fn own_namespaces(pidfd: BorrowedFd<'_>, mask: PeerProcessMask) -> Result<OwnNamespaces, String> {
    let every = NAMESPACES.iter().fold(mask, |every, &(bit, ..)| every | bit);
    let process = read_process(pidfd, every, &Arc::default());
    let refused = |e: Errno, what: &str| format!("{e} for the {what} of this process");
    if mask.contains(PeerProcessMask::ID)
        && let Err(e) = process.id
    {
        return Err(refused(e, "number"));
    }
    if mask.contains(PeerProcessMask::CGROUP)
        && let Err(e) = process.cgroup
    {
        return Err(refused(e, "cgroup"));
    }
    let mut own = OwnNamespaces::default();
    for (at, (bit, _, name)) in NAMESPACES.into_iter().enumerate() {
        match process.namespaces[at] {
            Ok(namespace) => own.0[at] = Some(namespace.inode),
            Err(e) if mask.contains(bit) => return Err(refused(e, &format!("{name} namespace"))),
            Err(_) => {}
        }
    }
    Ok(own)
}

/// What `pidfd` says of its process for the fields in `mask`, with each namespace marked where it is one of `own`.
pub(crate) fn read_process(pidfd: BorrowedFd<'_>, mask: PeerProcessMask, own: &Arc<OwnNamespaces>) -> PeerProcess {
    let unasked = Err(Errno::ENODATA);
    let mut process = PeerProcess {
        asked: mask,
        id: unasked,
        cgroup: unasked,
        namespaces: [Err(Errno::ENODATA); NAMESPACES.len()],
        own: Arc::clone(own),
    };
    if mask.contains(PeerProcessMask::ID) {
        process.id = process_number(pidfd);
    }
    if mask.contains(PeerProcessMask::CGROUP) {
        process.cgroup = cgroup_id(pidfd);
    }
    for (at, (bit, request, _)) in NAMESPACES.into_iter().enumerate() {
        if mask.contains(bit) {
            process.namespaces[at] = namespace_inode(pidfd, request).map(|inode| PeerNamespace {
                inode,
                own: own.0[at] == Some(inode),
            });
        }
    }
    process
}

/// The handle that pidfs gives a process, which holds its number alone (`pidfs_encode_fh` in `fs/pidfs.c`).
#[repr(C)]
struct PidfsHandle {
    handle_bytes: libc::c_uint,
    handle_type: libc::c_int,
    number: u64,
}

/// `FILEID_KERNFS` (`include/linux/exportfs.h`), the type of a pidfs handle.
const FILEID_KERNFS: libc::c_int = 0xfe;

/// `FD_PIDFS_ROOT` (`include/uapi/linux/fcntl.h`), which stands for pidfs where `open_by_handle_at(2)` takes a mount.
const FD_PIDFS_ROOT: libc::c_int = -10002;

fn process_number(pidfd: BorrowedFd<'_>) -> errno::Result<u64> {
    let mut handle = PidfsHandle {
        handle_bytes: size_of::<u64>() as libc::c_uint,
        handle_type: 0,
        number: 0,
    };
    let mut mount: libc::c_int = 0;
    // SAFETY: the path is an empty NUL-ended string, `mount` is storage for one int, and the kernel writes to `handle`
    // no more than its header and the eight bytes that it declares.
    Errno::result(unsafe {
        libc::syscall(
            libc::SYS_name_to_handle_at,
            pidfd.as_raw_fd(),
            c"".as_ptr(),
            &raw mut handle,
            &raw mut mount,
            libc::AT_EMPTY_PATH,
        )
    })?;
    Ok(handle.number)
}

/// A pidfd of the process that pidfs gave `number`.
fn open_by_number(number: u64) -> errno::Result<OwnedFd> {
    let handle = PidfsHandle {
        handle_bytes: size_of::<u64>() as libc::c_uint,
        handle_type: FILEID_KERNFS,
        number,
    };
    // SAFETY: the call only reads `handle`, which is as long as it declares.
    let raw = Errno::result(unsafe {
        libc::syscall(
            libc::SYS_open_by_handle_at,
            FD_PIDFS_ROOT,
            &raw const handle,
            libc::O_RDONLY | libc::O_CLOEXEC,
        )
    })?;
    // SAFETY: the call returned a fresh descriptor that nothing else owns.
    Ok(unsafe { owned_from_raw(raw as RawFd) })
}

fn cgroup_id(pidfd: BorrowedFd<'_>) -> errno::Result<u64> {
    // SAFETY: pidfd_info is plain data; zeroed is a valid initial value.
    let mut info: libc::pidfd_info = unsafe { std::mem::zeroed() };
    info.mask = u64::from(libc::PIDFD_INFO_CGROUPID);
    // SAFETY: the request's number carries the size of `info`, and the kernel writes no more than that.
    Errno::result(unsafe { libc::ioctl(pidfd.as_raw_fd(), libc::PIDFD_GET_INFO, std::ptr::addr_of_mut!(info)) })?;
    // The kernel names the fields it filled, and a kernel built without cgroups fills no id.
    if info.mask & u64::from(libc::PIDFD_INFO_CGROUPID) == 0 {
        return Err(Errno::EOPNOTSUPP);
    }
    Ok(info.cgroupid)
}

/// The inode number of the namespace that `request` opens. It names the namespace for as long as the namespace lives
/// (`nsfs_init_inode` in `fs/nsfs.c`).
fn namespace_inode(pidfd: BorrowedFd<'_>, request: libc::Ioctl) -> errno::Result<u64> {
    // SAFETY: the request takes no argument and answers with a new descriptor.
    let raw = Errno::result(unsafe { libc::ioctl(pidfd.as_raw_fd(), request, 0) })?;
    // SAFETY: the ioctl returned a fresh descriptor that nothing else owns.
    let namespace = unsafe { owned_from_raw(raw) };
    // SAFETY: stat is plain data; zeroed is a valid initial value.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fstat writes one `stat` into the storage it is given.
    Errno::result(unsafe { libc::fstat(namespace.as_raw_fd(), &mut stat) })?;
    Ok(stat.st_ino)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errno::retry_on_eintr;
    use std::io::{ErrorKind, Read, Write};
    use std::os::fd::IntoRawFd;
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    /// One end of a socket pair left in `pad` as the kernel leaves a pidfd there, and the end that sees it close.
    fn installed(pad: &mut PidfdPad) -> UnixStream {
        let (watch, held) = UnixStream::pair().unwrap();
        *pad.0 = held.into_raw_fd();
        watch
    }

    /// Whether the other end of `watch` closes within `wait`. A number that another thread reuses does not read as
    /// open here. A child that another test forks holds the end until it exits, so a close is given time.
    fn closes(mut watch: &UnixStream, wait: Duration) -> bool {
        watch.set_read_timeout(Some(wait)).unwrap();
        loop {
            match watch.read(&mut [0]) {
                Ok(0) => return true,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => return false,
                other => panic!("the watching end read {other:?}"),
            }
        }
    }

    const AT_ONCE: Duration = Duration::from_millis(10);
    const IN_TIME: Duration = Duration::from_secs(10);

    /// A pidfd of a child of this process that has exited and been reaped. The child shares this process's descriptor
    /// table and ends without a signal, so that it holds no descriptor of another test open and interrupts no wait.
    fn reaped() -> OwnedFd {
        let mut pidfd: RawFd = -1;
        // SAFETY: clone_args is plain data, and zeroed it asks for a child like `fork`'s.
        let mut args: libc::clone_args = unsafe { std::mem::zeroed() };
        args.flags = (libc::CLONE_PIDFD | libc::CLONE_FILES) as u64;
        args.pidfd = &raw mut pidfd as u64;
        // SAFETY: `args` is a whole `clone_args` whose `pidfd` points at storage for one descriptor, and the child
        // calls `_exit` alone, which is async-signal-safe.
        let pid = unsafe { libc::syscall(libc::SYS_clone3, &raw mut args, size_of::<libc::clone_args>()) };
        assert!(pid >= 0, "clone3: {}", std::io::Error::last_os_error());
        if pid == 0 {
            // SAFETY: async-signal-safe exit.
            unsafe { libc::_exit(0) };
        }
        // SAFETY: clone3 stored a descriptor that nothing else owns.
        let pidfd = unsafe { owned_from_raw(pidfd) };
        let pid = pid as libc::pid_t;
        // SAFETY: `pid` is a child that nothing else waits for, and the call takes a null status.
        let waited = retry_on_eintr(|| unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::__WALL) });
        assert_eq!(waited, Ok(pid));
        pidfd
    }

    /// The kernel answers `ESRCH` for the cgroup and the namespaces of a process that is gone, and still gives its
    /// number (`pidfd_info`, `pidfd_ioctl` and `pidfs_encode_fh` in `fs/pidfs.c`).
    #[test]
    fn the_probe_tells_a_refusal_of_what_was_asked_for_and_of_nothing_else() {
        let gone = reaped();
        let refused = |mask| own_namespaces(gone.as_fd(), mask).unwrap_err();
        let gone_of = |what| format!("{} for the {what} of this process", Errno::ESRCH);
        assert_eq!(refused(PeerProcessMask::USER_NS), gone_of("user namespace"));
        assert_eq!(refused(PeerProcessMask::CGROUP), gone_of("cgroup"));
        let own = own_namespaces(gone.as_fd(), PeerProcessMask::ID).expect("no namespace was asked for");
        assert_eq!(own.0, [None; NAMESPACES.len()]);
    }

    #[test]
    fn a_pad_closes_the_descriptor_that_nothing_took() {
        let mut pad = PidfdPad::new();
        let watch = installed(&mut pad);
        assert!(!closes(&watch, AT_ONCE));
        drop(pad);
        assert!(closes(&watch, IN_TIME));
    }

    #[test]
    fn a_pad_hands_its_descriptor_out_once() {
        let mut pad = PidfdPad::new();
        assert!(pad.take().is_none(), "the kernel has installed nothing yet");
        let watch = installed(&mut pad);
        let taken = pad.take().expect("the installed descriptor");
        assert!(pad.take().is_none());
        drop(pad);
        assert!(!closes(&watch, AT_ONCE), "the pad closed what it had handed out");
        UnixStream::from(taken)
            .write_all(b"x")
            .expect("the descriptor that was taken is the installed one");
        let mut byte = [0];
        (&watch).read_exact(&mut byte).unwrap();
        assert_eq!(&byte, b"x");
    }
}
