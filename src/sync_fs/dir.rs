//! Whole-directory name reads over an already-open descriptor.
//!
//! [`read_names`] gives one `Vec` of raw names with the type `readdir` reported for each, and [`Listing`] reads one
//! entry at a time from a cookie, for a listing a peer resumes, as NFS READDIR does. There is no io_uring `getdents`
//! opcode, so an async consumer runs these in an offload job over a descriptor its credential-checked step already
//! opened. Names out, nothing followed, nothing opened. The traversal is [`iter`](crate::sync_fs::iter) (feature
//! `fsiter`).
//!
//! **A shared description is single-reader.** [`read_names`] reads the descriptor it is given. [`Listing`] reads on a
//! `dup` of it. In both cases the read position lives in the open file description. Two readers of one description
//! consume each other's entries and get a short listing without an error. Reopening would give a private position. But
//! a fresh open is checked against the process that opens it, and root passes every such check. So this module never
//! reopens. The caller protects the position.

#[cfg(feature = "fsiter")]
use std::ffi::CStr;
use std::fmt;
use std::fs::File;
use std::io::{Seek, SeekFrom};
use std::mem::offset_of;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
#[cfg(feature = "fsiter")]
use std::os::fd::{IntoRawFd, OwnedFd};
#[cfg(feature = "fsiter")]
use std::os::unix::ffi::OsStrExt;
#[cfg(feature = "fsiter")]
use std::ptr::NonNull;

use crate::errno::{self, Errno};

/// The type `readdir` reported for one name, straight from `d_type`.
///
/// A hint, not a verdict: a filesystem may decline to fill it ([`Unknown`](NameKind::Unknown)), and an entry can change
/// type between the read and any later open — a consumer acting on the kind confirms it against the file it opens, as
/// [`iter`](crate::sync_fs::iter) does.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NameKind {
    /// `DT_DIR`.
    Dir,
    /// `DT_REG`.
    File,
    /// `DT_LNK`.
    Symlink,
    /// A FIFO, socket, or block/character device.
    Other,
    /// `DT_UNKNOWN`: the filesystem did not fill `d_type`.
    Unknown,
}

impl NameKind {
    fn from_d_type(d_type: u8) -> NameKind {
        match d_type {
            libc::DT_DIR => NameKind::Dir,
            libc::DT_REG => NameKind::File,
            libc::DT_LNK => NameKind::Symlink,
            libc::DT_UNKNOWN => NameKind::Unknown,
            _ => NameKind::Other,
        }
    }
}

/// One name from [`read_names`]: bytes exactly as the directory holds them — no UTF-8 assumption — with `.` and `..`
/// already dropped.
#[derive(Debug)]
pub struct DirEntryName {
    /// The entry's name bytes.
    pub name: Vec<u8>,
    /// What `readdir` said it is.
    pub kind: NameKind,
}

/// Read every name in the directory open at `fd`, in filesystem order.
///
/// One full drain per call. It rewinds `fd` and reads it. **The read spends the caller's position.** A caller that is
/// itself reading `fd`, or has handed it to a traversal, reopens for a position of its own
/// (`openat(fd, ".", O_RDONLY | O_DIRECTORY)`) first. Even a descriptor that is no directory is rewound before the read
/// refuses it with `ENOTDIR`.
///
/// Reading `fd` itself keeps the read on the descriptor's own authority. A fresh open would be checked against the
/// caller instead. The kernel refuses an `O_PATH` handle, such as an [`Anchor`](crate::uring_fs::Anchor), with `EBADF`.
/// An `openat2` through that handle would succeed and grant a read the handle was opened without.
///
/// **Unbounded.** Every name is held at once, so a listing a peer can grow belongs on
/// [`uring_fs::query_dir`](crate::uring_fs::query_dir), which pages. Order is the filesystem's own (ZAP hash order on
/// ZFS), and an entry renamed during the drain can be missed or reported twice, which is `readdir`'s contract.
pub fn read_names(fd: impl AsFd) -> errno::Result<Vec<DirEntryName>> {
    let mut names = Vec::new();
    read_names_with(fd, |kind, name| {
        names.push(DirEntryName {
            name: name.to_vec(),
            kind,
        })
    })?;
    Ok(names)
}

/// Hand every name in the directory open at `fd` to `each`, in filesystem order.
///
/// It reads `fd` as [`read_names`] does. The notes there on the position, on authority and on order apply here too.
/// Each name is lent for the one call. A caller that keeps names in a form of its own makes one copy of each this way.
/// After an error `each` may have seen some of the names.
pub fn read_names_with(fd: impl AsFd, mut each: impl FnMut(NameKind, &[u8])) -> errno::Result<()> {
    let fd = fd.as_fd();
    // SAFETY: `lseek` touches no memory.
    if unsafe { libc::lseek(fd.as_raw_fd(), 0, libc::SEEK_SET) } < 0 {
        return Err(Errno::last());
    }
    let (mut buffer, mut room) = (Vec::new(), FIRST_ROOM);
    while fill(fd, &mut buffer, room)? {
        let mut at = 0;
        while at < buffer.len() {
            let record = Record::read(&buffer[at..]).ok_or(Errno::EIO)?;
            at += record.len;
            if !record.is_dot() {
                each(NameKind::from_d_type(record.d_type), record.name);
            }
        }
        // A read that fills more than half the room comes from a large directory. More room reads it in fewer calls.
        if buffer.len() > room / 2 {
            room = (room * 4).min(MOST_ROOM);
        }
    }
    Ok(())
}

/// How much [`read_names_with`] reads at first. A small directory fits in one read of this size.
const FIRST_ROOM: usize = 32 << 10;

/// Read at most `room` bytes of the next records of `fd` into `buffer` and say whether there were any.
///
/// A directory removed since it was opened answers `ENOENT` (`iterate_dir`). This reads that as the end, as glibc does.
fn fill(fd: BorrowedFd<'_>, buffer: &mut Vec<u8>, room: usize) -> errno::Result<bool> {
    buffer.clear();
    buffer.reserve(room);
    // SAFETY: the kernel writes at most `room` bytes into the `room` bytes of spare capacity.
    let got = unsafe { libc::syscall(libc::SYS_getdents64, fd.as_raw_fd(), buffer.as_mut_ptr(), room) };
    if got < 0 {
        return match Errno::last() {
            Errno::ENOENT => Ok(false),
            error => Err(error),
        };
    }
    // SAFETY: the kernel initialized the first `got` bytes of the spare capacity.
    unsafe { buffer.set_len(got as usize) };
    Ok(got > 0)
}

/// A directory read one entry at a time from a cookie, for a listing that a peer resumes, as NFS READDIR does.
///
/// It reads on a dup. Like [`read_names`], it spends the caller's position. A cookie
/// is the kernel's `d_off`, the position after the entry it came with, and [`seek`](Listing::seek) goes on from there.
/// The cookie 0 is the beginning. On ZFS a cookie is a serialized ZAP cursor, which holds while the folder changes. `.`
/// and `..` are left out.
///
/// It reads through `getdents64` into `room` bytes the caller sizes, and not through glibc's `readdir`, whose buffer is
/// 128 KiB on a dataset and is thrown away at every seek, so a peer resuming for a few hundred names would read
/// thousands each time.
pub struct Listing {
    file: File,
    /// The records from the last read.
    buffer: Vec<u8>,
    /// How much `getdents64` may write at a time.
    room: usize,
    /// Where in `buffer` the next record starts.
    at: usize,
}

impl fmt::Debug for Listing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Listing")
            .field("file", &self.file)
            .field("room", &self.room)
            .finish_non_exhaustive()
    }
}

/// The least a [`Listing`] reads at a time. `getdents64` answers `EINVAL` when the next record does not fit, and a page
/// holds the longest name any file system gives.
const LEAST_ROOM: usize = 4096;

/// The most [`read_names_with`] or a [`Listing`] reads at a time, where glibc stops too.
const MOST_ROOM: usize = 1 << 20;

/// Where the fields of a record of `getdents64` lie.
const RECORD_INO: usize = offset_of!(libc::dirent64, d_ino);
const RECORD_OFF: usize = offset_of!(libc::dirent64, d_off);
const RECORD_LEN: usize = offset_of!(libc::dirent64, d_reclen);
const RECORD_TYPE: usize = offset_of!(libc::dirent64, d_type);
const RECORD_NAME: usize = offset_of!(libc::dirent64, d_name);

/// One record of `getdents64`.
struct Record<'a> {
    /// How many bytes it takes, which is where the next starts.
    len: usize,
    ino: u64,
    off: u64,
    d_type: u8,
    name: &'a [u8],
}

impl<'a> Record<'a> {
    /// The record `bytes` begin with, or `None` for one that does not lie within them with its name ended.
    fn read(bytes: &'a [u8]) -> Option<Record<'a>> {
        let word = |at: usize| -> Option<[u8; 8]> { bytes.get(at..at + 8)?.try_into().ok() };
        let len = bytes.get(RECORD_LEN..RECORD_LEN + 2)?;
        let len = u16::from_ne_bytes(len.try_into().ok()?) as usize;
        let name = bytes.get(RECORD_NAME..len)?;
        let end = name.iter().position(|&byte| byte == 0)?;
        Some(Record {
            len,
            ino: u64::from_ne_bytes(word(RECORD_INO)?),
            off: u64::from_ne_bytes(word(RECORD_OFF)?),
            d_type: *bytes.get(RECORD_TYPE)?,
            name: &name[..end],
        })
    }

    /// Whether it is `.` or `..`, which a listing leaves out.
    fn is_dot(&self) -> bool {
        self.name == b"." || self.name == b".."
    }
}

/// One entry of a [`Listing`], lent until the next is read.
#[derive(Debug)]
pub struct Entry<'a> {
    /// The entry's name bytes, as the directory holds them.
    pub name: &'a [u8],
    /// What the directory said it is.
    pub kind: NameKind,
    /// Its inode number, as the directory gives it.
    pub ino: u64,
    /// The cookie of the position after it, which [`Listing::seek`] goes on from.
    pub cookie: u64,
}

impl Listing {
    /// Open a listing over `fd`, from the beginning, on a dup of it, that reads about `room` bytes of records at a
    /// time. A record takes 19 bytes and its name and its NUL, rounded up to 8. It reads at least a page and at most a
    /// MiB at a time, however little or much is asked.
    ///
    /// An `O_PATH` descriptor is refused with `EBADF`, as [`read_names`] says, and what is not a directory with
    /// `ENOTDIR`.
    pub fn open(fd: impl AsFd, room: usize) -> errno::Result<Listing> {
        let file = File::from(fd.as_fd().try_clone_to_owned().map_err(errno_of)?);
        if !file.metadata().map_err(errno_of)?.is_dir() {
            return Err(Errno::ENOTDIR);
        }
        let mut listing = Listing {
            file,
            buffer: Vec::new(),
            room: room.clamp(LEAST_ROOM, MOST_ROOM),
            at: 0,
        };
        listing.seek(0)?;
        Ok(listing)
    }

    /// Go on from `cookie`, which an entry gave, or from the beginning for 0. A cookie the file system takes for no
    /// position is an error here, where `seekdir` could not say so and would have gone on from wherever the stream
    /// stood.
    pub fn seek(&mut self, cookie: u64) -> errno::Result<()> {
        self.buffer.clear();
        self.at = 0;
        // The cookie goes through as the kernel gave it.
        self.file.seek(SeekFrom::Start(cookie)).map_err(errno_of).map(|_| ())
    }

    /// The next entry, or `None` at the end.
    pub fn read(&mut self) -> errno::Result<Option<Entry<'_>>> {
        let at = loop {
            if self.at >= self.buffer.len() {
                self.at = 0;
                if !fill(self.file.as_fd(), &mut self.buffer, self.room)? {
                    return Ok(None);
                }
            }
            let at = self.at;
            let record = self.record(at)?;
            let (len, dot) = (record.len, record.is_dot());
            self.at = at + len;
            if !dot {
                break at;
            }
        };
        let record = self.record(at)?;
        Ok(Some(Entry {
            name: record.name,
            kind: NameKind::from_d_type(record.d_type),
            ino: record.ino,
            cookie: record.off,
        }))
    }

    /// The record at `at`. The kernel lays them out, so `EIO` is for one that lies outside what it filled.
    fn record(&self, at: usize) -> errno::Result<Record<'_>> {
        Record::read(&self.buffer[at..]).ok_or(Errno::EIO)
    }
}

/// The errno of `error`, which comes from a system call.
fn errno_of(error: std::io::Error) -> Errno {
    Errno::from_raw(error.raw_os_error().unwrap_or(libc::EIO))
}

/// The type, the inode, the offset after and the name of the record `ent`.
///
/// # Safety
///
/// `ent` points at a record `readdir` gave on a stream that has not been read since, and the name is valid for `'a`
/// only until that stream is read again.
///
/// A `&libc::dirent` must NOT be formed here. It would claim all 280 bytes of the struct over a record only `d_reclen`
/// bytes long, and the last record in a filled buffer ends where the valid data does. `d_ino`, `d_off` and `d_type` are
/// inside every record's fixed head, before the name.
#[cfg(feature = "fsiter")]
unsafe fn fields_of<'a>(ent: *mut libc::dirent) -> (u8, u64, u64, &'a [u8]) {
    // SAFETY: the caller's, and every field is read through `addr_of!`.
    unsafe {
        (
            std::ptr::addr_of!((*ent).d_type).read(),
            std::ptr::addr_of!((*ent).d_ino).read(),
            std::ptr::addr_of!((*ent).d_off).read() as u64,
            CStr::from_ptr(std::ptr::addr_of!((*ent).d_name).cast::<libc::c_char>()).to_bytes(),
        )
    }
}

/// One directory entry read from a [`Dir`].
#[cfg(feature = "fsiter")]
pub(crate) struct DirEntry {
    pub(crate) d_type: u8,
    /// Consulted only by the traversal's resume seek.
    pub(crate) d_ino: u64,
    pub(crate) name: std::ffi::OsString,
}

/// A minimal RAII wrapper over a `DIR *` from `fdopendir`.
#[cfg(feature = "fsiter")]
#[derive(Debug)]
pub(crate) struct Dir(NonNull<libc::DIR>);

// SAFETY: a `Dir` owns its `DIR` exclusively and is never shared, so it may be moved between threads. It is
// deliberately not `Sync`: concurrent `readdir` on one stream is unsafe.
#[cfg(feature = "fsiter")]
unsafe impl Send for Dir {}

#[cfg(feature = "fsiter")]
impl Dir {
    /// Take ownership of `fd` and open a directory stream on it.
    pub(crate) fn from_fd(fd: OwnedFd) -> errno::Result<Dir> {
        let raw = fd.into_raw_fd();
        // SAFETY: `raw` is a fresh owned dir fd; fdopendir takes ownership.
        let dirp = unsafe { libc::fdopendir(raw) };
        match NonNull::new(dirp) {
            Some(p) => Ok(Dir(p)),
            None => {
                let err = Errno::last();
                // SAFETY: fdopendir failed, so it did not take ownership.
                unsafe { libc::close(raw) };
                Err(err)
            }
        }
    }

    /// The stream's descriptor, which the traversal opens entries relative to.
    pub(crate) fn fd(&self) -> std::os::fd::RawFd {
        // SAFETY: `self.0` is a live DIR stream.
        unsafe { libc::dirfd(self.0.as_ptr()) }
    }

    pub(crate) fn next_entry(&mut self) -> errno::Result<Option<DirEntry>> {
        let ent = self.read_record()?;
        if ent.is_null() {
            return Ok(None);
        }
        // SAFETY: `ent` is the record `readdir` just gave, valid until the next read, and every field is copied out
        // before that.
        let (d_type, d_ino, _, name) = unsafe { fields_of(ent) };
        Ok(Some(DirEntry {
            d_type,
            d_ino,
            name: std::ffi::OsStr::from_bytes(name).to_os_string(),
        }))
    }

    /// The next record, or null at the end.
    fn read_record(&mut self) -> errno::Result<*mut libc::dirent> {
        // readdir signals end-of-directory and error both with NULL; clear errno first to tell them apart.
        Errno::clear();
        // SAFETY: `self.0` is a live DIR stream we own exclusively.
        let ent = unsafe { libc::readdir(self.0.as_ptr()) };
        if ent.is_null() {
            return match Errno::last_raw() {
                0 => Ok(ent),
                e => Err(Errno::from_raw(e)),
            };
        }
        Ok(ent)
    }
}

#[cfg(feature = "fsiter")]
impl Drop for Dir {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a live DIR stream; closedir closes its fd.
        unsafe { libc::closedir(self.0.as_ptr()) };
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd;
    use std::os::unix::ffi::{OsStrExt, OsStringExt};

    use super::*;

    /// The one caller shape this exists for: a directory holding every kind `readdir` can report, read whole through an
    /// fd.
    #[test]
    fn every_name_comes_back_with_its_kind() {
        let tmp = crate::tempdir().expect("tempdir");
        std::fs::write(tmp.path().join("plain"), b"x").expect("file");
        std::fs::create_dir(tmp.path().join("sub")).expect("dir");
        std::os::unix::fs::symlink("plain", tmp.path().join("link")).expect("symlink");
        let fifo = std::ffi::CString::new(tmp.path().join("pipe").into_os_string().into_vec()).expect("path");
        // SAFETY: `fifo` is a NUL-terminated path we own.
        let rc = unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo: {}", Errno::last());

        let dirf = std::fs::File::open(tmp.path()).expect("open dir");
        let mut got = read_names(dirf.as_fd()).expect("read_names");
        got.sort_by(|a, b| a.name.cmp(&b.name));
        let view: Vec<(&[u8], NameKind)> = got.iter().map(|e| (&e.name[..], e.kind)).collect();
        assert_eq!(
            view,
            vec![
                (&b"link"[..], NameKind::Symlink),
                (&b"pipe"[..], NameKind::Other),
                (&b"plain"[..], NameKind::File),
                (&b"sub"[..], NameKind::Dir),
            ],
            "four entries, dot and dot-dot never among them"
        );
    }

    /// An empty directory answers an empty list, not an error.
    #[test]
    fn a_listing_goes_on_from_a_cookie_and_ends_at_the_last() {
        use std::os::unix::fs::MetadataExt;
        let tmp = crate::tempdir().expect("tempdir");
        for name in ["a", "b", "c", "d", "e"] {
            std::fs::write(tmp.path().join(name), b"x").expect("file");
        }
        std::fs::create_dir(tmp.path().join("sub")).expect("dir");
        let dirf = std::fs::File::open(tmp.path()).expect("open dir");

        // Every entry once, with its inode and its kind, and the cookie of each is neither 0 nor 1 nor 2, which NFS
        // reserves.
        let mut listing = Listing::open(dirf.as_fd(), 0).expect("listing");
        let mut seen = Vec::new();
        while let Some(entry) = listing.read().expect("read") {
            let path = tmp.path().join(std::ffi::OsStr::from_bytes(entry.name));
            let meta = std::fs::symlink_metadata(&path).expect("metadata");
            assert_eq!(entry.ino, meta.ino(), "{path:?}");
            let kind = if meta.is_dir() { NameKind::Dir } else { NameKind::File };
            let hinted = entry.kind;
            assert!(hinted == NameKind::Unknown || hinted == kind, "{path:?}");
            assert!(entry.cookie > 2, "{path:?} has the cookie {}", entry.cookie);
            seen.push((entry.name.to_vec(), entry.cookie));
        }
        assert_eq!(seen.len(), 6, "dot and dot-dot never among them");

        // From the cookie of the second entry, a fresh listing gives what came after it, and from the cookie of the
        // last, nothing.
        let after_second = seen[1].1;
        let mut rest = Listing::open(dirf.as_fd(), 0).expect("listing");
        rest.seek(after_second).expect("seek");
        let mut names = Vec::new();
        while let Some(entry) = rest.read().expect("read") {
            names.push(entry.name.to_vec());
        }
        let want: Vec<Vec<u8>> = seen[2..].iter().map(|(n, _)| n.clone()).collect();
        assert_eq!(names, want);
        let after_last = seen[5].1;
        rest.seek(after_last).expect("seek");
        assert!(rest.read().expect("read").is_none());

        // The cookie 0 is the beginning again.
        rest.seek(0).expect("seek");
        let first = rest.read().expect("read").expect("an entry");
        assert_eq!(first.name, seen[0].0);
    }

    /// A folder of a thousand names, each 40 bytes long.
    fn names_in(path: &std::path::Path) {
        for n in 0..1000 {
            let name = format!("{n:040}");
            std::fs::write(path.join(name), b"").expect("file");
        }
    }

    /// A listing takes no more than its room from the kernel at a time, so a caller that wants a window of names does
    /// not read past it.
    #[test]
    fn a_listing_reads_no_more_than_its_room() {
        let tmp = crate::tempdir().expect("tempdir");
        names_in(tmp.path());
        let dirf = std::fs::File::open(tmp.path()).expect("open dir");
        let mut listing = Listing::open(dirf.as_fd(), 8192).expect("listing");
        assert!(listing.read().expect("read").is_some());
        assert!(!listing.buffer.is_empty(), "it read something");
        assert!(listing.buffer.len() <= 8192, "it read {}", listing.buffer.len());
    }

    /// A seek drops what the last read left unread, so what comes next is what the cookie names and not the next record
    /// in the buffer.
    #[test]
    fn a_seek_among_what_was_read_goes_where_it_says() {
        let tmp = crate::tempdir().expect("tempdir");
        names_in(tmp.path());
        let dirf = std::fs::File::open(tmp.path()).expect("open dir");
        let mut listing = Listing::open(dirf.as_fd(), 0).expect("listing");
        let first = listing.read().expect("read").expect("an entry").cookie;
        let second = listing.read().expect("read").expect("an entry");
        let second = second.name.to_vec();
        listing.seek(first).expect("seek");
        let again = listing.read().expect("read").expect("an entry");
        assert_eq!(again.name, second);
    }

    /// However little room is asked for, the longest name a file system here gives fits, where `getdents64` would
    /// answer `EINVAL`.
    #[test]
    fn a_room_too_small_for_a_name_still_reads_it() {
        let tmp = crate::tempdir().expect("tempdir");
        let name = "n".repeat(255);
        std::fs::write(tmp.path().join(&name), b"").expect("file");
        let dirf = std::fs::File::open(tmp.path()).expect("open dir");
        let mut listing = Listing::open(dirf.as_fd(), 1).expect("listing");
        let entry = listing.read().expect("read").expect("an entry");
        assert_eq!(entry.name, name.as_bytes());
    }

    /// A listing read a window at a time, each from a fresh listing and the cookie before it, gives every name once,
    /// across the reads of its room, on a dataset when the gate names one, whose cookies are serialized ZAP cursors
    /// (`zfs_readdir`), and on the temporary folder.
    #[test]
    fn windows_from_cookies_give_every_name_once() {
        let tmp = crate::tempdir().expect("tempdir");
        let dataset = std::env::var_os("TRUENAS_ROS_POSIX_DATASET");
        let dataset = dataset.map(std::path::PathBuf::from);
        let inside = dataset.map(|base| base.join(format!("listing-{}", std::process::id())));
        for path in [Some(tmp.path().join("many")), inside].iter().flatten() {
            std::fs::create_dir(path).expect("folder");
            names_in(path);
            let dirf = std::fs::File::open(path).expect("open dir");
            let (mut names, mut cookie) = (Vec::new(), 0);
            'windows: loop {
                let mut window = Listing::open(dirf.as_fd(), 4096).expect("listing");
                window.seek(cookie).expect("seek");
                for _ in 0..70 {
                    let Some(entry) = window.read().expect("read") else {
                        break 'windows;
                    };
                    names.push(entry.name.to_vec());
                    cookie = entry.cookie;
                }
            }
            std::fs::remove_dir_all(path).expect("clean up");
            assert_eq!(names.len(), 1000, "{path:?}");
            names.sort_unstable();
            names.dedup();
            assert_eq!(names.len(), 1000, "a name came twice in {path:?}");
        }
    }

    /// A folder removed while a listing is open reads as ended, as it does through `readdir`, and not as a failure of
    /// the caller's.
    #[test]
    fn a_listing_of_a_folder_removed_ends() {
        let tmp = crate::tempdir().expect("tempdir");
        let path = tmp.path().join("gone");
        std::fs::create_dir(&path).expect("folder");
        let dirf = std::fs::File::open(&path).expect("open dir");
        let mut listing = Listing::open(dirf.as_fd(), 0).expect("listing");
        std::fs::remove_dir(&path).expect("remove");
        assert!(listing.read().expect("read").is_none());
    }

    /// A cookie that is no position is said to be one, where `seekdir` would have gone on from wherever the stream
    /// stood.
    #[test]
    fn a_cookie_that_is_no_position_is_refused() {
        let tmp = crate::tempdir().expect("tempdir");
        let dirf = std::fs::File::open(tmp.path()).expect("open dir");
        let mut listing = Listing::open(dirf.as_fd(), 0).expect("listing");
        assert_eq!(listing.seek(u64::MAX), Err(Errno::EINVAL));
    }

    /// What [`read_names`] refuses at once, a listing refuses at once.
    #[test]
    fn a_listing_of_what_is_no_folder_is_refused() {
        use std::os::unix::fs::OpenOptionsExt;
        let tmp = crate::tempdir().expect("tempdir");
        let path = tmp.path().join("plain");
        std::fs::write(&path, b"x").expect("file");
        let plain = std::fs::File::open(&path).expect("open file");
        let refused = Listing::open(plain.as_fd(), 0).expect_err("a file");
        assert_eq!(refused, Errno::ENOTDIR);
        let held = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH)
            .open(tmp.path())
            .expect("open O_PATH");
        let refused = Listing::open(held.as_fd(), 0).expect_err("O_PATH");
        assert_eq!(refused, Errno::EBADF);
    }

    /// A record that does not lie within what the kernel filled, or whose name does not end, is refused rather than
    /// read past.
    #[test]
    fn a_record_that_does_not_fit_is_refused() {
        let mut bytes = vec![0u8; RECORD_NAME + 8];
        let set_len = |bytes: &mut Vec<u8>, len: u16| {
            bytes[RECORD_LEN..RECORD_LEN + 2].copy_from_slice(&len.to_ne_bytes());
        };
        bytes[RECORD_NAME] = b'a';
        set_len(&mut bytes, (RECORD_NAME + 8) as u16);
        let record = Record::read(&bytes).expect("a record");
        assert_eq!(record.name, b"a");
        assert!(!record.is_dot());
        set_len(&mut bytes, 0);
        assert!(Record::read(&bytes).is_none(), "shorter than its head");
        set_len(&mut bytes, (RECORD_NAME + 9) as u16);
        assert!(Record::read(&bytes).is_none(), "past the end");
        set_len(&mut bytes, (RECORD_NAME + 8) as u16);
        bytes[RECORD_NAME..].fill(b'a');
        assert!(Record::read(&bytes).is_none(), "a name with no end");
        assert!(Record::read(&[0; 4]).is_none(), "shorter than a head");
    }

    #[test]
    fn an_empty_directory_reads_empty() {
        let tmp = crate::tempdir().expect("tempdir");
        let dirf = std::fs::File::open(tmp.path()).expect("open dir");
        let got = read_names(dirf.as_fd()).expect("read_names");
        assert!(got.is_empty());
    }

    /// A descriptor that is not a directory is refused with the kernel's own answer rather than an empty read.
    #[test]
    fn a_non_directory_is_refused() {
        let tmp = crate::tempdir().expect("tempdir");
        let path = tmp.path().join("plain");
        std::fs::write(&path, b"x").expect("file");
        let f = std::fs::File::open(&path).expect("open file");
        let err = read_names(f.as_fd()).expect_err("must refuse");
        assert_eq!(err, Errno::ENOTDIR);
    }

    /// A consumed offset does not hide entries: the stream is rewound, so a second read over the same descriptor is the
    /// whole directory again.
    #[test]
    fn a_second_read_is_still_the_whole_directory() {
        let tmp = crate::tempdir().expect("tempdir");
        std::fs::write(tmp.path().join("a"), b"").expect("file");
        std::fs::write(tmp.path().join("b"), b"").expect("file");
        let dirf = std::fs::File::open(tmp.path()).expect("open dir");
        let first = read_names(dirf.as_fd()).expect("first");
        let second = read_names(dirf.as_fd()).expect("second");
        assert_eq!(first.len(), 2);
        assert_eq!(second.len(), 2);
    }

    /// A folder that takes more than one read, with a larger room after the first, gives every name once. It runs on
    /// the temporary folder and on the dataset the gate names.
    #[test]
    fn a_folder_larger_than_one_read_comes_back_whole() {
        let tmp = crate::tempdir().expect("tempdir");
        let dataset = std::env::var_os("TRUENAS_ROS_POSIX_DATASET");
        let dataset = dataset.map(std::path::PathBuf::from);
        let inside = dataset.map(|base| base.join(format!("names-{}", std::process::id())));
        for path in [Some(tmp.path().join("many")), inside].iter().flatten() {
            std::fs::create_dir(path).expect("folder");
            names_in(path);
            let dirf = std::fs::File::open(path).expect("open dir");
            let mut names: Vec<Vec<u8>> = read_names(dirf.as_fd())
                .expect("read_names")
                .into_iter()
                .map(|e| e.name)
                .collect();
            std::fs::remove_dir_all(path).expect("clean up");
            assert_eq!(names.len(), 1000, "a name came twice or not at all in {path:?}");
            names.sort_unstable();
            let want: Vec<Vec<u8>> = (0..1000).map(|n| format!("{n:040}").into_bytes()).collect();
            assert_eq!(names, want, "{path:?}");
        }
    }

    /// The record `readdir` hands back is `d_reclen` bytes, far less than `size_of::<libc::dirent>()`, which is why
    /// `next_entry` reads through `addr_of!`. Driven over raw `getdents64` so the valid region is known precisely.
    #[test]
    fn a_directory_record_is_shorter_than_the_struct_that_describes_it() {
        use std::os::fd::AsRawFd;
        let tmp = crate::tempdir().expect("tempdir");
        for i in 0..64 {
            std::fs::write(tmp.path().join(format!("n{i:02}")), b"").expect("file");
        }
        let f = std::fs::File::open(tmp.path()).expect("open dir");
        let mut buf = [0u8; 512];
        // SAFETY: a live directory fd and a buffer of its own length.
        let n = unsafe { libc::syscall(libc::SYS_getdents64, f.as_raw_fd(), buf.as_mut_ptr(), buf.len()) };
        assert!(n > 0, "getdents64: {}", Errno::last());
        let n = n as usize;
        let (mut shortest, mut tightest) = (usize::MAX, usize::MAX);
        let mut off = 0usize;
        while off < n {
            // SAFETY: `off` is inside the filled region and each record's fixed head is within it; `d_reclen` walks to
            // the next.
            let reclen = unsafe {
                let ent = buf.as_ptr().add(off).cast::<libc::dirent64>();
                std::ptr::addr_of!((*ent).d_reclen).read() as usize
            };
            assert!(reclen > 0 && off + reclen <= n, "malformed d_reclen");
            shortest = shortest.min(reclen);
            tightest = tightest.min(n - off);
            off += reclen;
        }
        let claimed = std::mem::size_of::<libc::dirent>();
        assert!(
            shortest < claimed,
            "shortest record {shortest} B, &libc::dirent claims {claimed} B"
        );
        assert!(
            tightest < claimed,
            "the last record leaves {tightest} valid bytes and a \
             &libc::dirent formed there would claim {claimed}"
        );
    }

    /// The kernel refuses an `O_PATH` handle with `EBADF`. An `openat2` through the handle would succeed.
    #[test]
    fn an_o_path_descriptor_is_refused() {
        use std::os::fd::{FromRawFd, OwnedFd};
        let tmp = crate::tempdir().expect("tempdir");
        std::fs::write(tmp.path().join("a"), b"").expect("file");
        let c = std::ffi::CString::new(tmp.path().as_os_str().as_bytes()).expect("path");
        // SAFETY: a NUL-terminated path we own; O_PATH takes no rights.
        let raw = unsafe { libc::open(c.as_ptr(), libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) };
        assert!(raw >= 0, "open O_PATH: {}", Errno::last());
        // SAFETY: `raw` is a fresh owned descriptor.
        let anchor = unsafe { OwnedFd::from_raw_fd(raw) };
        assert_eq!(
            read_names(anchor.as_fd()).expect_err("O_PATH must be refused"),
            Errno::EBADF,
        );

        // The same directory, opened for read, still drains - so the refusal is about the descriptor's access and not
        // about the directory.
        let ok = std::fs::File::open(tmp.path()).expect("open O_RDONLY");
        assert_eq!(read_names(ok.as_fd()).expect("readable").len(), 1);
    }

    /// The drain spends the caller's position, and the reopen the docs prescribe is what protects it.
    ///
    /// The frame is deliberately unread before the drain, since glibc buffers a whole `getdents64` at the first
    /// `readdir`, which would hide the moved offset on a small directory.
    #[cfg(feature = "fsiter")]
    #[test]
    fn a_drain_spends_the_position_and_a_reopen_protects_it() {
        let tmp = crate::tempdir().expect("tempdir");
        for i in 0..50 {
            std::fs::write(tmp.path().join(format!("f{i:03}")), b"x").expect("file");
        }

        // Sharing the description: the walk loses its remainder.
        let dirf = std::fs::File::open(tmp.path()).expect("open dir");
        let dup = dirf.as_fd().try_clone_to_owned().expect("dup");
        let mut walk = Dir::from_fd(dup).expect("fdopendir");
        assert_eq!(read_names(dirf.as_fd()).expect("drain").len(), 50);
        let mut seen = 0usize;
        while walk.next_entry().expect("walk").is_some() {
            seen += 1;
        }
        assert!(seen < 52, "a shared description is single-reader: the drain spends it");

        // A description of its own: untouched.
        let dirf2 = std::fs::File::open(tmp.path()).expect("open dir");
        let own = crate::sync_fs::openat2(
            dirf2.as_fd(),
            ".",
            crate::sync_fs::OpenHow::new().flags(crate::sync_fs::OFlag::O_RDONLY | crate::sync_fs::OFlag::O_DIRECTORY),
        )
        .expect("reopen");
        let mut walk2 = Dir::from_fd(own).expect("fdopendir");
        assert_eq!(read_names(dirf2.as_fd()).expect("drain").len(), 50);
        let mut seen2 = 0usize;
        while walk2.next_entry().expect("walk").is_some() {
            seen2 += 1;
        }
        assert_eq!(seen2, 52, "50 files plus . and .., all still there");
    }

    /// The `d_type` mapping, pinned over the raw constants because no mountable filesystem produces `DT_UNKNOWN` on
    /// demand.
    #[test]
    fn the_d_type_mapping_is_total() {
        assert_eq!(NameKind::from_d_type(libc::DT_DIR), NameKind::Dir);
        assert_eq!(NameKind::from_d_type(libc::DT_REG), NameKind::File);
        assert_eq!(NameKind::from_d_type(libc::DT_LNK), NameKind::Symlink);
        assert_eq!(NameKind::from_d_type(libc::DT_UNKNOWN), NameKind::Unknown);
        for special in [
            libc::DT_FIFO,
            libc::DT_SOCK,
            libc::DT_CHR,
            libc::DT_BLK,
            0xEE, // a value no kernel defines stays a special, not a panic
        ] {
            assert_eq!(NameKind::from_d_type(special), NameKind::Other);
        }
    }
}
