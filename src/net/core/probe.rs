//! Kernel capability probes: the construction-time ones (and the getsockopt `URING_CMD` filler they share), which fail
//! fast with a clear validation error instead of mysteriously shedding every connection at accept time, and the
//! per-handshake kTLS key readback a `ready()` runs before a connection is served as encrypted.

use crate::errno::Errno;
use crate::error::Error;
use crate::fd::owned_from_raw;
use crate::net::core::pidfd::{OwnNamespaces, PeerProcessMask, PidfdPad, own_namespaces};
use crate::uring::ring::Ring;
use crate::uring::sys::*;
use std::mem::size_of;
use std::os::fd::{AsFd, AsRawFd};
use std::sync::Arc;

/// Do the kernel's TLS TX **and** RX directions both hold keys on `fd`?
///
/// `getsockopt(SOL_TLS, TLS_TX/TLS_RX)` with the 4-byte `tls_crypto_info` header answers 0 only once that direction's
/// keys are installed, `-EBUSY` for a ULP with no keys, and `-ENOPROTOOPT` with no ULP at all (`do_tls_getsockopt_conf`
/// in `net/tls/tls_main.c`). A socket keyed in neither or one direction passes bytes through in the clear, so serving
/// it as encrypted publishes plaintext.
pub(crate) fn ktls_keyed_both_ways(fd: std::os::fd::RawFd) -> bool {
    let keyed = |dir: i32| {
        // The 4-byte header form (version + cipher_type): the kernel refuses anything shorter and fills exactly this
        // much when asked, so the probe needs no per-cipher sizing.
        let mut info = [0u8; 4];
        let mut len = info.len() as libc::socklen_t;
        // SAFETY: writes at most `len` bytes into `info`.
        let rc = unsafe { libc::getsockopt(fd, SOL_TLS, dir, info.as_mut_ptr().cast(), &mut len) };
        rc == 0
    };
    keyed(TLS_TX) && keyed(TLS_RX)
}

/// Fill `sqe` as a `SOCKET_URING_OP_GETSOCKOPT(SOL_SOCKET, optname)` command reading `optlen` bytes into `optval`
/// (which must be a stable address until the CQE reaps). See `SOCKET_URING_OP_GETSOCKOPT` in `sys.rs` for the SQE field
/// overlay. The caller sets `fd` (plus `IOSQE_FIXED_FILE` for a pool slot) and `user_data`; the CQE `res` is the
/// written optlen or `-errno`.
pub(crate) fn fill_getsockopt_cmd(sqe: &mut IoUringSqe, optname: i32, optval: u64, optlen: u32) {
    sqe.opcode = IORING_OP_URING_CMD;
    // cmd_op lives in the low half of off/addr2.
    sqe.off_addr2 = u64::from(SOCKET_URING_OP_GETSOCKOPT);
    // level (low) and optname (high) overlay the addr field (LE).
    sqe.addr = (libc::SOL_SOCKET as u32 as u64) | ((optname as u32 as u64) << 32);
    // optlen overlays file_index; optval overlays addr3.
    sqe.file_index = optlen;
    sqe.addr3 = optval;
}

/// Probe whether this kernel accepts socket `URING_CMD`s on `AF_UNIX`.
///
/// The getsockopt command exists since Linux 6.7, but a too-strict `prot->ioctl` guard rejected every socket command on
/// `AF_UNIX` (whose `struct proto` has no ioctl) with `EOPNOTSUPP` until the cmd_net fix (6.18.16 in the 6.18 series).
/// Probing a throwaway socketpair through the just-created - and otherwise idle - ring turns "every unix connection
/// mysteriously shed" into an immediate, actionable construction error.
pub(crate) fn probe_unix_peercred(ring: &mut Ring) -> crate::Result<()> {
    let mut fds = [0i32; 2];
    // SAFETY: `fds` is a valid out-array for the two descriptors.
    Errno::result(unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    })?;
    // SAFETY: socketpair returned two fresh owned fds (closed on all paths).
    let pair = unsafe { (owned_from_raw(fds[0]), owned_from_raw(fds[1])) };

    // Boxed so the kernel's landing pad can outlive an (unreachable) error path below without ever pointing at a dead
    // stack frame.
    // SAFETY: ucred is plain data; zeroed is a valid initial value.
    let mut cred: Box<libc::ucred> = Box::new(unsafe { std::mem::zeroed() });
    let optval = std::ptr::addr_of_mut!(*cred) as u64;
    ring.push_sqe(|sqe| {
        fill_getsockopt_cmd(sqe, libc::SO_PEERCRED, optval, size_of::<libc::ucred>() as u32);
        sqe.fd = pair.0.as_raw_fd();
        sqe.user_data = u64::MAX; // reaped below; never reaches the loop
    })?;
    let res = loop {
        if let Err(e) = ring.submit_and_wait(1) {
            // Enter failed with the op state unknowable: keep the landing pad alive rather than risk a kernel write
            // into freed memory.
            std::mem::forget(cred);
            return Err(e.into());
        }
        // `submit_and_wait` returns without a completion only on CQ backpressure - impossible on this idle ring - so
        // this cannot spin.
        if let Some(cqe) = ring.reap() {
            break cqe.res;
        }
    };
    if res == size_of::<libc::ucred>() as i32 {
        return Ok(());
    }
    Err(Error::Validation(format!(
        "unix_peercred requires io_uring socket commands on AF_UNIX \
         (Linux >= 6.18.16, the cmd_net ioctl-guard fix); probe got {}",
        if res < 0 {
            Errno::from_raw(-res).to_string()
        } else {
            format!("optlen {res}")
        }
    )))
}

/// Probe whether this kernel hands out a peer's pidfd through a socket `URING_CMD` and answers through it what `mask`
/// asks for, and return the namespaces this process runs in.
///
/// The peer of a socketpair is the process that made it (`unix_socketpair` in `net/unix/af_unix.c`), so the pidfd
/// fetched here is this process's own. The kernel lets a process inspect itself whatever its privileges
/// (`__ptrace_may_access` in `kernel/ptrace.c`), so a refusal here comes from the kernel's build or its version.
pub(crate) fn probe_unix_peerpidfd(ring: &mut Ring, mask: PeerProcessMask) -> crate::Result<Arc<OwnNamespaces>> {
    let mut fds = [0i32; 2];
    // SAFETY: `fds` is a valid out-array for the two descriptors.
    Errno::result(unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    })?;
    // SAFETY: socketpair returned two fresh owned fds (closed on all paths).
    let pair = unsafe { (owned_from_raw(fds[0]), owned_from_raw(fds[1])) };

    let mut pad = PidfdPad::new();
    let optval = pad.addr();
    ring.push_sqe(|sqe| {
        fill_getsockopt_cmd(sqe, libc::SO_PEERPIDFD, optval, size_of::<libc::c_int>() as u32);
        sqe.fd = pair.0.as_raw_fd();
        sqe.user_data = u64::MAX; // reaped below; never reaches the loop
    })?;
    let res = loop {
        if let Err(e) = ring.submit_and_wait(1) {
            // Enter failed with the op state unknowable: keep the landing pad alive rather than risk a kernel write
            // into freed memory.
            std::mem::forget(pad);
            return Err(e.into());
        }
        // `submit_and_wait` returns without a completion only on CQ backpressure - impossible on this idle ring - so
        // this cannot spin.
        if let Some(cqe) = ring.reap() {
            break cqe.res;
        }
    };
    let got = match pad.take() {
        Some(pidfd) if res == size_of::<libc::c_int>() as i32 => match own_namespaces(pidfd.as_fd(), mask) {
            Ok(own) => return Ok(Arc::new(own)),
            Err(refused) => refused,
        },
        _ if res < 0 => Errno::from_raw(-res).to_string(),
        _ => format!("optlen {res}"),
    };
    Err(Error::Validation(format!(
        "unix_peerpidfd requires SO_PEERPIDFD through io_uring socket commands on AF_UNIX (Linux >= 6.18.16) and a \
         kernel that answers what its mask asks for; probe got {got}"
    )))
}

/// Probe whether this kernel serves the socket `GETSOCKOPT` `URING_CMD` (Linux >= 6.8), the exact command every TCP
/// accept's `SO_PEERNAME` fetch issues. It probes that command and not the older `SIOCOUTQ`, which landed a release
/// earlier. A `SO_TYPE` getsockopt on a fresh unconnected TCP socket returns the 4-byte type where supported and
/// `-EOPNOTSUPP` where not.
pub(crate) fn probe_tcp_cmd(ring: &mut Ring) -> crate::Result<()> {
    // SAFETY: standard socket() call; result checked against the sentinel.
    let raw = Errno::result(unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) })?;
    // SAFETY: socket() returned a fresh owned fd.
    let sock = unsafe { owned_from_raw(raw) };
    // The kernel writes the 4-byte option value into `val` while the command is in flight; the Box keeps its address
    // stable and it outlives the reap.
    let mut val: Box<i32> = Box::new(0);
    let optval = std::ptr::addr_of_mut!(*val) as u64;
    ring.push_sqe(|sqe| {
        fill_getsockopt_cmd(sqe, libc::SO_TYPE, optval, size_of::<i32>() as u32);
        sqe.fd = sock.as_raw_fd();
        sqe.user_data = u64::MAX; // reaped below; never reaches the loop
    })?;
    let res = loop {
        if let Err(e) = ring.submit_and_wait(1) {
            // Enter failed with the op state unknowable: keep the landing pad alive rather than risk a kernel write
            // into freed memory.
            std::mem::forget(val);
            return Err(e.into());
        }
        // `submit_and_wait` returns without a completion only on CQ backpressure - impossible on this idle ring - so
        // this cannot spin.
        if let Some(cqe) = ring.reap() {
            break cqe.res;
        }
    };
    drop(val);
    drop(sock);
    if res >= 0 {
        return Ok(());
    }
    Err(Error::Validation(format!(
        "TCP listeners require io_uring socket GETSOCKOPT commands (Linux >= \
         6.8) for per-connection peer addresses; probe got {}",
        Errno::from_raw(-res)
    )))
}

/// Probe whether this kernel has the TLS ULP (the `tls` module or `CONFIG_TLS`) that kernel-TLS listeners require.
/// Attaching `TCP_ULP="tls"` to a fresh unconnected TCP socket fails `ENOTCONN` when the ULP is present, since its init
/// wants an established socket, so it shows availability without a handshake.
pub(crate) fn probe_ktls() -> crate::Result<()> {
    // SAFETY: standard socket() call; result checked against the -1 sentinel.
    let raw = Errno::result(unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) })?;
    // SAFETY: socket() returned a fresh owned fd (closed on drop).
    let sock = unsafe { owned_from_raw(raw) };
    let tls = b"tls\0";
    // SAFETY: setsockopt reads `tls` (4 bytes) as the ULP name; the fd is live.
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::IPPROTO_TCP,
            TCP_ULP,
            tls.as_ptr().cast(),
            tls.len() as libc::socklen_t,
        )
    };
    if rc == 0 {
        return Ok(()); // attached (unusual on an unconnected socket, but fine)
    }
    let err = Errno::last();
    // Fail closed. Only `ENOTCONN` from `tls_init`, which refuses a socket not in `TCP_ESTABLISHED`, shows the ULP is
    // present. A ULP name that is not registered reports `ENOENT` from `__tcp_ulp_find_autoload` and a kernel with no
    // TCP_ULP support `ENOPROTOOPT`, so treating `ENOENT` as success would quietly shed every kTLS connection.
    if err == Errno::ENOTCONN {
        return Ok(());
    }
    Err(Error::Validation(format!(
        "kTLS listeners require the kernel TLS ULP (CONFIG_TLS / the `tls` \
         module); the setsockopt(TCP_ULP=\"tls\") probe got {err}"
    )))
}
