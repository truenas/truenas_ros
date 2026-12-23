//! `mknodat(2)` - create a FIFO or a socket relative to a descriptor.

use crate::errno::{self, retry_on_eintr};
use crate::path::TnPath;
use std::os::fd::{AsFd, AsRawFd};

use super::Mode;

/// What [`mknodat`] creates.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NodeKind {
    /// A FIFO.
    Fifo,
    /// The name of a unix socket, with no socket bound to it.
    Socket,
}

/// Create a node of the type `kind` named `name` **directly inside** `dirfd`, with permission bits `mode`, which the
/// caller's umask still masks. It creates no device.
///
/// **Single component only, for [`mkdirat`](super::mkdirat)'s reason.** An empty name, `.`, `..` and anything
/// containing `/` are refused with `EINVAL` by [`path::component_defect`](crate::path::component_defect).
///
/// A name that is taken answers `EEXIST`, even when it is a symlink that points at nothing.
///
/// See [`mknodat(2)`](https://man7.org/linux/man-pages/man2/mknodat.2.html).
pub fn mknodat<P, Fd>(dirfd: Fd, name: &P, kind: NodeKind, mode: Mode) -> errno::Result<()>
where
    P: ?Sized + TnPath,
    Fd: AsFd,
{
    let raw = dirfd.as_fd().as_raw_fd();
    let node = match kind {
        NodeKind::Fifo => libc::S_IFIFO,
        NodeKind::Socket => libc::S_IFSOCK,
    };
    name.with_tn_path(|cstr| {
        if crate::path::component_defect(cstr.to_bytes()).is_some() {
            return Err(errno::Errno::EINVAL);
        }
        retry_on_eintr(|| unsafe { libc::mknodat(raw, cstr.as_ptr(), node | mode.bits(), 0) })
    })??;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tempdir;
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};

    const MODE: Mode = Mode::from_bits_truncate(0o600);

    #[test]
    fn each_kind_is_made_with_its_type_and_mode() {
        let tmp = tempdir().unwrap();
        let root = std::fs::File::open(tmp.path()).unwrap();
        for (name, kind) in [("fifo", NodeKind::Fifo), ("socket", NodeKind::Socket)] {
            mknodat(&root, name, kind, MODE).unwrap();
            let made = std::fs::symlink_metadata(tmp.path().join(name)).unwrap();
            let found = (made.file_type().is_fifo(), made.file_type().is_socket());
            assert_eq!(found, (kind == NodeKind::Fifo, kind == NodeKind::Socket), "{kind:?}");
            assert_eq!(made.permissions().mode() & 0o7777, 0o600, "{kind:?}");
        }
    }

    #[test]
    fn a_name_that_is_taken_is_eexist() {
        let tmp = tempdir().unwrap();
        std::fs::write(tmp.path().join("taken"), b"kept").unwrap();
        let root = std::fs::File::open(tmp.path()).unwrap();
        assert_eq!(mknodat(&root, "taken", NodeKind::Fifo, MODE), Err(errno::Errno::EEXIST));
        assert_eq!(std::fs::read(tmp.path().join("taken")).unwrap(), b"kept");
    }

    /// `out` is a symlink that leads out of the directory, so a walk through it would create the node at its target.
    #[test]
    fn a_name_of_more_than_one_component_is_refused() {
        let (tmp, outside) = (tempdir().unwrap(), tempdir().unwrap());
        std::os::unix::fs::symlink(outside.path(), tmp.path().join("out")).unwrap();
        let root = std::fs::File::open(tmp.path()).unwrap();
        let absolute = outside.path().join("made");
        for name in ["", ".", "..", "out/made", "made/", absolute.to_str().unwrap()] {
            assert_eq!(
                mknodat(&root, name, NodeKind::Fifo, MODE),
                Err(errno::Errno::EINVAL),
                "{name:?}"
            );
        }
        assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 0);
    }
}
