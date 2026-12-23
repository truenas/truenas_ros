//! Blocking (synchronous) filesystem bindings - the `sync_fs` umbrella.
//!
//! The umbrella root is the base syscall layer (feature `sync-fs`): [`statx`], [`openat2`], [`mkdirat`], [`mknodat`],
//! [`unlinkat`], [`fchown`], [`renameat2`], [`safe_open`], atomic writes, whole-directory name reads ([`dir`]), and the
//! shared flag types ([`AtFlags`], [`OFlag`], [`Mode`]). Each sibling subsystem is a named submodule behind its own
//! feature: [`xattr`], [`acl`] (NFS4/POSIX1E), [`fhandle`], [`iter`] (feature `fsiter`), and [`shutil`]. Mount topology
//! and idmapped-mount support live in [`crate::mount`], and the io_uring counterpart is `crate::uring_fs` (feature
//! `uring-fs`).

#[cfg(feature = "sync-fs")]
mod atomic;
#[cfg(feature = "sync-fs")]
mod chown;
#[cfg(feature = "sync-fs")]
pub mod dir;
#[cfg(feature = "sync-fs")]
mod linkat;
#[cfg(feature = "sync-fs")]
mod mkdirat;
#[cfg(feature = "sync-fs")]
mod mknodat;
#[cfg(feature = "sync-fs")]
pub(crate) mod openat2;
#[cfg(feature = "sync-fs")]
mod readlink;
#[cfg(feature = "sync-fs")]
mod renameat2;
#[cfg(feature = "sync-fs")]
mod safe_open;
#[cfg(feature = "sync-fs")]
mod statfs;
#[cfg(feature = "sync-fs")]
mod statx;
#[cfg(feature = "sync-fs")]
mod unlinkat;
#[cfg(feature = "sync-fs")]
mod zfsattr;
#[cfg(feature = "sync-fs")]
mod zfssetattr;

#[cfg(feature = "acl")]
pub mod acl;
#[cfg(feature = "fanotify")]
pub mod fanotify;
#[cfg(feature = "fhandle")]
pub mod fhandle;
#[cfg(feature = "fsiter")]
pub mod iter;
#[cfg(feature = "shutil")]
pub mod shutil;
#[cfg(feature = "xattr")]
pub mod xattr;

#[cfg(feature = "sync-fs")]
pub use atomic::{AtomicWriteOptions, atomic_replace, atomic_write};
#[cfg(feature = "sync-fs")]
pub use chown::fchown;
#[cfg(feature = "sync-fs")]
pub use linkat::linkat;
#[cfg(feature = "sync-fs")]
pub use mkdirat::mkdirat;
#[cfg(feature = "sync-fs")]
pub use mknodat::{NodeKind, mknodat};
#[cfg(feature = "sync-fs")]
pub use openat2::{OpenHow, ResolveFlag, openat2};
#[cfg(feature = "sync-fs")]
pub use readlink::freadlink;
#[cfg(feature = "sync-fs")]
pub use renameat2::{RenameFlags, renameat2};
#[cfg(feature = "sync-fs")]
pub use safe_open::safe_open;
#[cfg(feature = "sync-fs")]
pub use statfs::{Statfs, fstatfs};
#[cfg(feature = "sync-fs")]
pub use statx::{AclType, Statx, StatxAttr, StatxMask, StatxRaw, StatxTimestamp, StatxTimestampRaw, makedev, statx};
#[cfg(feature = "sync-fs")]
pub use unlinkat::unlinkat;
#[cfg(feature = "sync-fs")]
pub use zfsattr::{ZfsAttr, fget_zfs_attrs, fset_zfs_attrs};
#[cfg(feature = "sync-fs")]
pub use zfssetattr::{SetTime, ZFS_SETATTR, ZfsSetattr};

#[cfg(feature = "sync-fs")]
tn_bitflags! {
    /// Flags for the `*at` family of syscalls (`AT_*`).
    pub struct AtFlags: libc::c_int {
        /// Do not dereference a terminal symbolic link.
        AT_SYMLINK_NOFOLLOW;
        /// Dereference a terminal symbolic link.
        AT_SYMLINK_FOLLOW;
        /// Do not trigger automounts.
        AT_NO_AUTOMOUNT;
        /// Operate on the fd itself when the path is empty.
        AT_EMPTY_PATH;
        /// `statx`: force synchronisation with the server/device.
        AT_STATX_FORCE_SYNC = 0x2000;
        /// `statx`: do not synchronise; return cached attributes.
        AT_STATX_DONT_SYNC = 0x4000;
        /// Apply to an entire mount subtree (e.g. `mount_setattr`).
        AT_RECURSIVE = 0x8000;
    }
}

#[cfg(feature = "sync-fs")]
tn_bitflags! {
    /// File status/creation flags (`O_*`) for [`openat2`] and friends.
    pub struct OFlag: libc::c_int {
        /// Open for reading only.
        O_RDONLY;
        /// Open for writing only.
        O_WRONLY;
        /// Open for reading and writing.
        O_RDWR;
        /// Append to the file on every write.
        O_APPEND;
        /// Enable signal-driven I/O.
        O_ASYNC;
        /// Close the descriptor automatically on `exec`.
        O_CLOEXEC;
        /// Create the file if it does not exist.
        O_CREAT;
        /// Bypass the page cache (direct I/O).
        O_DIRECT;
        /// Fail unless the path names a directory.
        O_DIRECTORY;
        /// With `O_CREAT`, fail if the file already exists.
        O_EXCL;
        /// Allow opening files larger than 2 GiB (a no-op on 64-bit).
        O_LARGEFILE;
        /// Do not update the file's last-access time.
        O_NOATIME;
        /// Do not make a terminal the controlling terminal.
        O_NOCTTY;
        /// Fail if the trailing path component is a symbolic link.
        O_NOFOLLOW;
        /// Open in non-blocking mode.
        O_NONBLOCK;
        /// Obtain a path-reference descriptor (no read/write).
        O_PATH;
        /// Write synchronously (data and metadata).
        O_SYNC;
        /// Write synchronously (data only).
        O_DSYNC;
        /// Create an unnamed temporary file in the named directory.
        O_TMPFILE;
        /// Truncate the file to zero length on open.
        O_TRUNC;
    }
}

#[cfg(feature = "sync-fs")]
tn_bitflags! {
    /// File mode / permission bits (`S_*`).
    pub struct Mode: libc::mode_t {
        /// Read, write, and execute for the owner.
        S_IRWXU as libc::mode_t;
        /// Read for the owner.
        S_IRUSR as libc::mode_t;
        /// Write for the owner.
        S_IWUSR as libc::mode_t;
        /// Execute for the owner.
        S_IXUSR as libc::mode_t;
        /// Read, write, and execute for the group.
        S_IRWXG as libc::mode_t;
        /// Read for the group.
        S_IRGRP as libc::mode_t;
        /// Write for the group.
        S_IWGRP as libc::mode_t;
        /// Execute for the group.
        S_IXGRP as libc::mode_t;
        /// Read, write, and execute for others.
        S_IRWXO as libc::mode_t;
        /// Read for others.
        S_IROTH as libc::mode_t;
        /// Write for others.
        S_IWOTH as libc::mode_t;
        /// Execute for others.
        S_IXOTH as libc::mode_t;
        /// Set-user-ID on execution.
        S_ISUID as libc::mode_t;
        /// Set-group-ID on execution.
        S_ISGID as libc::mode_t;
        /// Sticky bit.
        S_ISVTX as libc::mode_t;
    }
}
