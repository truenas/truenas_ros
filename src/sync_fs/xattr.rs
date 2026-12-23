//! Extended-attribute I/O on open file descriptors.
//!
//! [`fgetxattr`] / [`fsetxattr`] / [`flistxattr`] size their own buffers, retry a value that grows under the reader,
//! and enforce a 2 MiB per-value cap. [`fsetxattr_proc`] sets a file held `O_PATH`.

use crate::errno::{self, Errno, retry_on_eintr};
use crate::path::TnPath;
use std::ffi::{CStr, CString};
use std::os::fd::{AsFd, AsRawFd, RawFd};

/// Maximum extended-attribute value size accepted (2 MiB).
pub const XATTR_SIZE_MAX: usize = 2 * 1024 * 1024;

/// Kernel cap on the combined size of an xattr name list (`XATTR_LIST_MAX`).
const XATTR_LIST_MAX: usize = 64 * 1024;

tn_bitflags! {
    /// Flags for [`fsetxattr`] and [`fsetxattr_proc`] (`XATTR_CREATE` / `XATTR_REPLACE`).
    pub struct XattrFlags: libc::c_int {
        /// Fail with `EEXIST` if the attribute already exists.
        XATTR_CREATE;
        /// Fail with `ENODATA` if the attribute does not already exist.
        XATTR_REPLACE;
    }
}

/// Read the extended attribute `name` from an open file descriptor.
///
/// `name` is any [`TnPath`] - a `&str` for a literal, or the [`CStr`] that [`flistxattr`] returns for a discovered
/// attribute whose bytes need not be UTF-8.
///
/// Returns `Err(Errno::ENODATA)` if the attribute is absent and `Err(Errno::E2BIG)` if its value exceeds
/// [`XATTR_SIZE_MAX`].
pub fn fgetxattr<Fd: AsFd, N: ?Sized + TnPath>(fd: Fd, name: &N) -> errno::Result<Vec<u8>> {
    let raw = fd.as_fd().as_raw_fd();
    name.with_tn_path(|name| fgetxattr_cstr(raw, name))?
}

/// How many times a value that keeps growing under the reader is re-probed before giving up.
pub(crate) const XATTR_SIZE_RETRIES: u32 = 4;

/// Buffer size for attempt `tries` at reading a value the kernel just sized at `size`.
///
/// At least one byte, so the pointer handed to the kernel is valid even for an empty value; from the first retry
/// onward, half again, so a value growing steadily under the reader converges instead of spinning at exactly its last
/// observed size. The async reader in `uring_fs::query_dir` runs the same policy over the ring, and the two are only
/// comparable if they share this.
pub(crate) fn xattr_retry_cap(size: usize, tries: u32) -> usize {
    if tries == 0 {
        size.max(1)
    } else {
        (size + size / 2).clamp(1, XATTR_SIZE_MAX)
    }
}

/// Whether an `fgetxattr` errno means "your buffer was too small", which the kernel spells two ways.
///
/// `do_getxattr` (`fs/xattr.c:852-857`) ends by rewriting the filesystem's `-ERANGE` to `-E2BIG` whenever the
/// *caller's* buffer is at or above the kernel's own `XATTR_SIZE_MAX`:
///
/// ```text
/// } else if (error == -ERANGE && ctx->size >= XATTR_SIZE_MAX) {
///         error = -E2BIG;
/// ```
///
/// That constant is 65536 (`uapi/linux/limits.h:16`) and the rewrite has no `IS_LARGE_XATTR` guard, so where values may
/// reach `XATTR_LARGE_SIZE_MAX` (2 MiB, `limits.h:18`), which [`XATTR_SIZE_MAX`] here follows, a retry buffer of 64 KiB
/// or more reports a short read as `E2BIG`.
///
/// Both retry loops screen the *probed* length against [`XATTR_SIZE_MAX`], so a value genuinely past the cap is still
/// refused `E2BIG` - by the probe, not by this.
pub(crate) fn is_short_buffer(e: Errno) -> bool {
    matches!(e, Errno::ERANGE | Errno::E2BIG)
}

/// First-read buffer, so a value at or under this costs one syscall and no size probe. The same policy and size as the
/// async sibling's `DISCOVER_BUF` (`uring_fs/query_dir.rs`).
const INITIAL_BUF: usize = 4096;

fn fgetxattr_cstr(raw: RawFd, name: &CStr) -> errno::Result<Vec<u8>> {
    // Read first, and size only on a short buffer ([`is_short_buffer`]), then probe the current size and retry a
    // bounded number of times, over-allocating so a steadily growing value converges.
    let mut cap = INITIAL_BUF;
    let mut tries = 0u32;
    loop {
        let mut buf = vec![0u8; cap];
        let read =
            retry_on_eintr(|| unsafe { libc::fgetxattr(raw, name.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) });
        match read {
            Ok(n) => {
                buf.truncate(n as usize);
                // Give the first-read buffer's surplus back when the value is small, since callers hold these values
                // far longer than the read. The shrink's memcpy is skipped when the value fills more than half the
                // buffer.
                if buf.capacity() / 2 >= buf.len() {
                    buf.shrink_to_fit();
                }
                return Ok(buf);
            }
            Err(e) if is_short_buffer(e) => {
                tries += 1;
                if tries >= XATTR_SIZE_RETRIES {
                    return Err(Errno::ERANGE);
                }
                let size = retry_on_eintr(|| unsafe { libc::fgetxattr(raw, name.as_ptr(), std::ptr::null_mut(), 0) })?
                    as usize;
                if size > XATTR_SIZE_MAX {
                    return Err(Errno::E2BIG);
                }
                cap = xattr_retry_cap(size, tries);
            }
            Err(e) => return Err(e),
        }
    }
}

/// Set the extended attribute `name` to `value` on an open file descriptor.
///
/// `value` longer than [`XATTR_SIZE_MAX`] is rejected with `Err(Errno::E2BIG)`.
pub fn fsetxattr<Fd: AsFd, N: ?Sized + TnPath>(fd: Fd, name: &N, value: &[u8], flags: XattrFlags) -> errno::Result<()> {
    if value.len() > XATTR_SIZE_MAX {
        return Err(Errno::E2BIG);
    }
    let raw = fd.as_fd().as_raw_fd();
    name.with_tn_path(|name| {
        retry_on_eintr(|| unsafe {
            libc::fsetxattr(raw, name.as_ptr(), value.as_ptr().cast(), value.len(), flags.bits())
        })
    })??;
    Ok(())
}

/// Set the extended attribute `name` to `value` on `fd` through its path under `/proc/thread-self/fd`, so `fd` may be
/// opened `O_PATH`, which [`fsetxattr`] refuses with `EBADF`. It is for a file that cannot be opened, such as a
/// symlink, a FIFO or a socket.
///
/// The last step of the path jumps to the file itself (`proc_pid_get_link` in `fs/proc/base.c`), so a symlink opened
/// `O_PATH` with `O_NOFOLLOW` is set rather than its target. The kernel checks the calling thread as it does for
/// `fsetxattr`. It needs `/proc` mounted in the process's root.
pub fn fsetxattr_proc<Fd: AsFd, N: ?Sized + TnPath>(
    fd: Fd,
    name: &N,
    value: &[u8],
    flags: XattrFlags,
) -> errno::Result<()> {
    use std::io::Write as _;
    // The longest path, of the largest descriptor number, takes 32 bytes with its NUL.
    let mut path = [0u8; 32];
    write!(&mut path[..], "/proc/thread-self/fd/{}", fd.as_fd().as_raw_fd()).expect("the path of a descriptor fits");
    name.with_tn_path(|name| {
        retry_on_eintr(|| unsafe {
            libc::setxattr(
                path.as_ptr().cast(),
                name.as_ptr(),
                value.as_ptr().cast(),
                value.len(),
                flags.bits(),
            )
        })
    })??;
    Ok(())
}

/// Remove the extended attribute `name` from an open file descriptor.
///
/// Returns `Err(Errno::ENODATA)` if the attribute is absent.
pub fn fremovexattr<Fd: AsFd, N: ?Sized + TnPath>(fd: Fd, name: &N) -> errno::Result<()> {
    let raw = fd.as_fd().as_raw_fd();
    name.with_tn_path(|name| retry_on_eintr(|| unsafe { libc::fremovexattr(raw, name.as_ptr()) }))??;
    Ok(())
}

/// List the names of the extended attributes on an open file descriptor.
///
/// Names are returned as [`CString`]s carrying the kernel's raw bytes. An xattr name need not be UTF-8 (the `user.`
/// namespace accepts arbitrary bytes), and the value is the NUL-terminated string the fd-xattr syscalls take directly.
pub fn flistxattr<Fd: AsFd>(fd: Fd) -> errno::Result<Vec<CString>> {
    let raw = fd.as_fd().as_raw_fd();
    let mut buf = vec![0u8; 256];
    let len = loop {
        let res = retry_on_eintr(|| unsafe { libc::flistxattr(raw, buf.as_mut_ptr().cast(), buf.len()) });
        match res {
            Ok(n) => break n as usize,
            // `ERANGE` alone, unlike [`is_short_buffer`]. `listxattr` (`fs/xattr.c:988-991`) rewrites to `E2BIG`
            // against `XATTR_LIST_MAX`, which is 64 KiB on both sides, so that fires only when this loop is at its
            // ceiling and about to answer `E2BIG` itself.
            Err(Errno::ERANGE) => {
                if buf.len() >= XATTR_LIST_MAX {
                    return Err(Errno::E2BIG);
                }
                buf = vec![0u8; XATTR_LIST_MAX];
            }
            Err(e) => return Err(e),
        }
    };
    // The kernel returns the names NUL-separated; each non-empty segment carries no interior NUL, so it is a valid
    // `CString` verbatim.
    Ok(buf[..len]
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .filter_map(|s| CString::new(s).ok())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The retry loops enter on "the buffer was too small" and nothing else, which the kernel spells two ways. Without
    /// `E2BIG` a large value growing under the reader would read as oversized, and with every errno an absent attribute
    /// would cost a probe and three more reads.
    #[test]
    fn a_short_buffer_is_the_only_retry_signal() {
        for e in [Errno::ERANGE, Errno::E2BIG] {
            assert!(is_short_buffer(e), "{e} must re-probe and retry");
        }
        for e in [
            Errno::ENODATA,
            Errno::EACCES,
            Errno::EPERM,
            Errno::EOPNOTSUPP,
            Errno::EINTR,
            Errno::EIO,
        ] {
            assert!(!is_short_buffer(e), "{e} is not a sizing failure");
        }
    }
}
