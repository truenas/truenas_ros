//! A chain of steps on one file, staged as links of io_uring ([`FsConn::chain`]). The first steps are a reopen into a
//! slot of the ring's registered table and an `ftruncate`. Then come up to [`Chain::SETS`] sets of xattrs, a statx, an
//! fsync and a close. Each step is present or not, and they run in that order.
//!
//! **How a link ends decides how the chain is counted.** A step that fails ends a plain link (`req_set_fail` from
//! `io_issue_sqe` in `io_uring/io_uring.c`), and so does a step cancelled on its worker (`io_wq_submit_work` in
//! `io_uring/io_uring.c`). So every step but the reopen and the last carries `IOSQE_IO_HARDLINK`, and once the reopen
//! worked nothing ends the chain before its last step (`io_disarm_next` in `io_uring/timeout.c`). The reopen skips its
//! completion, which then posts only when it ends the chain. The statx skips its own and reads into a buffer whose mask
//! shows whether it ran, and the chain reads that mask whether or not a failed statx posts a completion. A step that
//! fails at prep fails them all (`io_submit_fail_init`), and only the first step posts when it skips its completion, so
//! a statx first in its link posts its completion. Each link then posts exactly one completion that is counted in
//! flight, its last step's or the reopen's, and the rest are [`chain_mid`], which nothing counts.
//!
//! **A size runs first, alone.** The reopen and the `ftruncate` go as one link, and the rest is staged from the
//! `ftruncate`'s completion once it worked, since a hard link would run the rest after a failed `ftruncate`, and a
//! refused size must set nothing.
//!
//! **A set with another after it runs alone.** The core stages each set after the first from the completion of the
//! one before, once that set worked. So a set that fails stops the sets after it. A hard link would run them, and a
//! plain one would cancel the statx, the fsync and the close too. After a set that fails the core stages those three
//! alone. A link so holds one set at most, and the last set goes with the statx, the fsync and the close.
//!
//! **A file held `O_PATH` is set through `/proc`.** With [`Chain::through_proc`] each set is io_uring's `SETXATTR` of
//! the file's path under `/proc/thread-self/fd`, since `FSETXATTR` of an `O_PATH` descriptor is `EBADF`
//! (`path_setxattrat` in `fs/xattr.c`). The path names the object itself, a symlink and not its target. Such a chain
//! has no reopen, no size and no fsync, since none of them takes an `O_PATH` descriptor, and nothing commits its sets.
//!
//! **No slot is left to the caller.** Op slot `i` reopens into slot `base + i` of the registered table, so a chain that
//! has an op has a slot. A chain can end before its close once its reopen worked. A failed `ftruncate`, a close
//! cancelled before it ran or a refused stage of a later link ends it so. It then leaves a file in the slot, which the
//! core empties at once ([`Ring::clear_file`](crate::uring::ring::Ring::clear_file)) before the op slot goes back. A
//! failed reopen, and a failure at prep of a link the reopen heads, leave it empty.

use super::*;
use crate::uring::sys::{
    IORING_OP_CLOSE, IORING_OP_SETXATTR, IOSQE_CQE_SKIP_SUCCESS, IOSQE_FIXED_FILE, IOSQE_IO_HARDLINK, IoUringSqe,
};
use std::cell::UnsafeCell;

/// The steps of one chain ([`FsConn::chain`]), each present or not, run in the order of the fields.
#[derive(Debug)]
pub struct Chain {
    /// The file the reopen opens again and the statx reads, which may be held `O_PATH`, or with no reopen the file every
    /// step names.
    pub file: File,
    /// Open `file` again into the op's own slot of the ring's registered table, which every later step names and the
    /// chain closes last.
    pub reopen: Option<Reopen>,
    /// The length to `ftruncate` the file to.
    pub truncate: Option<u64>,
    /// The xattrs to set, each a name and a value, run in the order of their places. A set that fails stops the sets
    /// after it, and [`ChainDone::into_values`] gives each value back at its place.
    pub sets: [Option<(&'static CStr, Vec<u8>)>; Chain::SETS],
    /// The fields to statx of `file`, read after the sets, which [`ChainDone::stat`] gives.
    pub statx: Option<StatxMask>,
    /// Whether to `fsync` the file.
    pub sync: bool,
    /// Whether to set through the path of `file` under `/proc/thread-self/fd`, for a file held `O_PATH` that cannot be
    /// opened again, such as a symlink, a socket or a FIFO. A chain with it and a reopen, a size or an fsync is
    /// refused.
    pub through_proc: bool,
}

impl Chain {
    /// The most sets a chain takes. That is the most xattrs that one change of metadata writes. An example is the
    /// attributes in [`ZFS_SETATTR`], then the ACL that guards a folder and the ACL it gives to new files.
    pub const SETS: usize = 3;
}

/// Who a chain's reopen opens the file as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reopen {
    /// As the personality the chain runs as, which the open checks against the file as an open by name does, as
    /// [`FsConn::reopen_proc`] checks it.
    AsCaller(ReopenAccess),
    /// Under the ring owner's credentials, for an access a server has already decided, as
    /// [`FsConn::reopen_proc_as_root`] opens it.
    AsRing(ReopenAccess),
}

impl Reopen {
    fn access(self) -> ReopenAccess {
        match self {
            Reopen::AsCaller(a) | Reopen::AsRing(a) => a,
        }
    }
}

/// A step of a chain whose result [`ChainDone::step`] gives. The statx has none, since its buffer shows whether it ran
/// ([`ChainDone::stat`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainStep {
    /// The reopen into the op's slot.
    Reopen,
    /// The `ftruncate`.
    Truncate,
    /// The set at this place of [`Chain::sets`].
    Set(usize),
    /// The `fsync`.
    Sync,
    /// The close of the op's slot, which every chain with a reopen ends with.
    Close,
}

impl ChainStep {
    /// Where its result goes in [`ChainDone`], or `None` for a set past [`Chain::SETS`].
    fn index(self) -> Option<usize> {
        match self {
            ChainStep::Reopen => Some(0),
            ChainStep::Truncate => Some(1),
            ChainStep::Set(place) => (place < Chain::SETS).then_some(2 + place),
            ChainStep::Sync => Some(2 + Chain::SETS),
            ChainStep::Close => Some(3 + Chain::SETS),
        }
    }
}

/// The results a chain keeps, one for each [`ChainStep`].
const RESULTS: usize = 4 + Chain::SETS;

// `FsConn::chain` marks each step a chain has with a bit of a `u8`.
const _: () = assert!(RESULTS <= 8);

/// The result of a step that posted nothing.
const NOT_RAN: i32 = i32::MIN;

/// What a chain answered, handed to its callback once its last completion arrives.
#[derive(Debug)]
pub struct ChainDone {
    res: [i32; RESULTS],
    stat: StatxRaw,
    refused: bool,
    values: [Option<Vec<u8>>; Chain::SETS],
}

impl ChainDone {
    /// What `step` answered, or `None` for a step that posted nothing. A step posts nothing when the chain did not have
    /// it, or when it is a reopen that worked, whose completion is skipped. It also posts nothing when it never ran. A
    /// failed reopen ends the chain. A failed `ftruncate` keeps the rest from being staged, and a failed set keeps the
    /// sets after it from being staged. Every step the core refused to run answers its refusal. A set past
    /// [`Chain::SETS`] answers `None`.
    pub fn step(&self, step: ChainStep) -> Option<crate::Result<i32>> {
        let res = self.res[step.index()?];
        (res != NOT_RAN).then(|| map_res(res).map_err(Into::into))
    }

    /// The statx, or `None` when the chain had none or it did not run or failed, since its mask was cleared before.
    pub fn stat(&self) -> Option<Statx> {
        (self.stat.stx_mask != 0).then(|| Statx::from_raw(self.stat))
    }

    /// Whether this crate refused to run the chain, or a later link of it, rather than the kernel answering. A marked
    /// `EBUSY` is for a full op table or submission queue, and is worth a retry. A marked `EINVAL` is for a chain with
    /// no step or no personality, one [`Chain::through_proc`] with a reopen, a size or an fsync, or on a ring without
    /// the slots.
    pub fn was_refused(&self) -> bool {
        self.refused
    }

    /// The value of each set, back at its place for its next use.
    pub fn into_values(self) -> [Option<Vec<u8>>; Chain::SETS] {
        self.values
    }
}

/// The steps a link of a chain stages, a set by its place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Reopen,
    Truncate,
    Set(u8),
    Statx,
    Sync,
    Close,
}

impl Step {
    /// Where its result goes in [`ChainDone`], or `None` for the statx.
    fn index(self) -> Option<usize> {
        let step = match self {
            Step::Reopen => ChainStep::Reopen,
            Step::Truncate => ChainStep::Truncate,
            Step::Set(place) => ChainStep::Set(usize::from(place)),
            Step::Sync => ChainStep::Sync,
            Step::Close => ChainStep::Close,
            Step::Statx => return None,
        };
        step.index()
    }
}

/// The steps of one link, at most five.
#[derive(Clone, Copy)]
struct Steps {
    list: [Step; 5],
    len: usize,
}

impl Steps {
    fn new() -> Steps {
        Steps {
            list: [Step::Close; 5],
            len: 0,
        }
    }

    fn push_if(&mut self, present: bool, step: Step) {
        if present {
            self.list[self.len] = step;
            self.len += 1;
        }
    }

    fn as_slice(&self) -> &[Step] {
        &self.list[..self.len]
    }
}

/// What a chain keeps beside its op slot while it runs, one for each slot of the op table, made only on a ring with the
/// chain slots ([`FsCore::enable_chains`]), so no other ring pays for the buffer of the statx.
///
/// Both outlive the op's reap until the callback copies them out, which [`deliver_embedded`] runs straight after the
/// reap, before anything can stage another chain on the slot.
pub(crate) struct Chains {
    /// The first slot of the registered table past the pool, so op slot `i` reopens into `base + i`.
    base: u32,
    entries: Box<[ChainEntry]>,
    /// The buffer of each slot's statx, which the kernel writes whole as the statx runs, its mask cleared before. Apart
    /// from `entries` and reached by pointer alone, since a step's completion is routed while the statx after it may
    /// be writing.
    stats: Box<[UnsafeCell<StatxRaw>]>,
}

/// A chain's state beside its op slot.
struct ChainEntry {
    /// What each step answered, by [`ChainStep`], or [`NOT_RAN`].
    res: [i32; RESULTS],
    /// The personality the steps on the file run as.
    pers: u16,
    /// The mask of the statx.
    mask: u32,
    /// The name of each set by its place. The value of the first place is in the op slot's own value field, as for
    /// any xattr op. The values of the other places are in `values`.
    names: [Option<&'static CStr>; Chain::SETS],
    values: [Option<Vec<u8>>; Chain::SETS - 1],
    /// A bit for the place of each set not yet staged.
    pending: u8,
    /// The place of the set in the link in flight, whose completion with more to come gives its result.
    current: u8,
    /// The statx, the fsync and the close are not yet staged.
    tail: bool,
    statx: bool,
    sync: bool,
    /// The chain reopened into its slot, so it closes it last.
    reopens: bool,
    /// The sets name the file's path under `/proc/thread-self/fd`, which the op slot's name bytes hold.
    proc: bool,
    /// The last step of the link in flight, whose completion is the one tagged [`TAG_CHAIN_END`].
    end: Step,
    /// The core refused to stage a later link.
    refused: bool,
}

impl ChainEntry {
    fn new() -> ChainEntry {
        ChainEntry {
            res: [NOT_RAN; RESULTS],
            pers: 0,
            mask: 0,
            names: [None; Chain::SETS],
            values: Default::default(),
            pending: 0,
            current: 0,
            tail: false,
            statx: false,
            sync: false,
            reopens: false,
            proc: false,
            end: Step::Close,
            refused: false,
        }
    }

    /// The next link after the reopen and the size. A set with another after it goes alone, and the last set goes with
    /// the statx, the fsync and the close. With no set left those three go alone, once, and then nothing is left.
    fn next_link(&mut self) -> Steps {
        let mut s = Steps::new();
        if self.pending != 0 {
            let place = self.pending.trailing_zeros() as u8;
            self.pending &= !(1 << place);
            self.current = place;
            s.push_if(true, Step::Set(place));
            if self.pending != 0 {
                return s;
            }
        }
        if std::mem::take(&mut self.tail) {
            s.push_if(self.statx, Step::Statx);
            s.push_if(self.sync, Step::Sync);
            s.push_if(self.reopens, Step::Close);
        }
        s
    }

    /// The name and the value of the set in `steps` as its SQE names them, with `first` the value of the first place.
    /// A link holds one set at most.
    fn set_operands(&self, first: Option<&Vec<u8>>, steps: &Steps) -> (u64, u64, u32) {
        let Some(place) = steps.as_slice().iter().find_map(|s| match s {
            Step::Set(place) => Some(usize::from(*place)),
            _ => None,
        }) else {
            return (0, 0, 0);
        };
        let name = self.names[place].map_or(0, |n| n.as_ptr() as u64);
        let value = match place {
            0 => first,
            _ => self.values[place - 1].as_ref(),
        };
        let (ptr, len) = value.map_or((0, 0), |v| (v.as_ptr() as u64, v.len() as u32));
        (name, ptr, len)
    }
}

/// A statx buffer that reads as not run.
fn zeroed_statx() -> StatxRaw {
    // SAFETY: `StatxRaw` is plain integers, for which all zeros is a value.
    unsafe { std::mem::zeroed() }
}

/// What the SQEs of a link point at.
struct Fill {
    /// The slot of the registered table the steps name, with a reopen.
    fixed: Option<u32>,
    /// The file the caller gave, which the statx reads and, with no reopen, every step names.
    raw_fd: RawFd,
    pers: u16,
    /// The name and the value of the link's set ([`ChainEntry::set_operands`]).
    set: (u64, u64, u32),
    /// The path of the file under `/proc/thread-self/fd` that a set names in place of the file, with
    /// [`Chain::through_proc`].
    proc_path: Option<u64>,
    stat: u64,
    mask: u32,
    len: u64,
    /// The folder of descriptors, the name of the file in it, the `open_how` and the personality of the reopen.
    reopen: Option<(RawFd, u64, u64, u16)>,
}

/// Stage `steps` as one link for op `op_slot`, as [`chain`](self) lays out.
fn stage_link(eng: &mut Engine, op_slot: u32, gen32: u32, steps: &[Step], f: &Fill) -> Result<(), Errno> {
    let n = steps.len();
    eng.stage_fs_chain(n, |i, sqe| {
        let step = steps[i];
        let last = i + 1 == n;
        let tag = match step {
            _ if last => TAG_CHAIN_END,
            Step::Reopen => TAG_CHAIN_REOPEN,
            Step::Set(_) => TAG_CHAIN_SET,
            Step::Statx => TAG_CHAIN_STATX,
            Step::Sync => TAG_CHAIN_SYNC,
            Step::Truncate | Step::Close => {
                debug_assert!(false, "{step:?} ends its link");
                TAG_CHAIN_END
            }
        };
        sqe.user_data = pack_raw(tag, op_slot, gen32);
        if !last && step != Step::Reopen {
            sqe.flags |= IOSQE_IO_HARDLINK;
        }
        let on_file = |sqe: &mut IoUringSqe| match f.fixed {
            Some(s) => {
                sqe.fd = s as RawFd;
                sqe.flags |= IOSQE_FIXED_FILE;
            }
            None => sqe.fd = f.raw_fd,
        };
        match step {
            Step::Reopen => {
                let (dir, name, how, pers) = f.reopen.expect("a reopen has its operands");
                sqe.opcode = IORING_OP_OPENAT2;
                sqe.fd = dir;
                sqe.addr = name;
                sqe.off_addr2 = how;
                sqe.len = size_of::<RawOpenHow>() as u32;
                sqe.file_index = f.fixed.map_or(0, |s| s + 1);
                // The inline try always fails, as `stage_reopen_proc` says.
                sqe.flags |= IOSQE_ASYNC | IOSQE_CQE_SKIP_SUCCESS;
                sqe.personality = pers;
            }
            Step::Truncate => {
                sqe.opcode = IORING_OP_FTRUNCATE;
                on_file(sqe);
                sqe.off_addr2 = f.len;
                sqe.personality = f.pers;
            }
            Step::Set(_) => {
                match f.proc_path {
                    Some(path) => {
                        sqe.opcode = IORING_OP_SETXATTR;
                        sqe.addr3 = path;
                    }
                    None => {
                        sqe.opcode = IORING_OP_FSETXATTR;
                        on_file(sqe);
                    }
                }
                (sqe.addr, sqe.off_addr2, sqe.len) = f.set;
                sqe.personality = f.pers;
            }
            Step::Statx => {
                // STATX names no registered slot (`io_uring/opdef.c`), so it reads the caller's file.
                static EMPTY: &CStr = c"";
                sqe.opcode = IORING_OP_STATX;
                sqe.fd = f.raw_fd;
                sqe.addr = EMPTY.as_ptr() as u64;
                sqe.op_flags = statx_at_flags(AtFlags::AT_EMPTY_PATH);
                sqe.len = f.mask;
                sqe.off_addr2 = f.stat;
                if !last && i > 0 {
                    sqe.flags |= IOSQE_CQE_SKIP_SUCCESS;
                }
            }
            Step::Sync => {
                sqe.opcode = IORING_OP_FSYNC;
                on_file(sqe);
                sqe.personality = f.pers;
            }
            Step::Close => {
                sqe.opcode = IORING_OP_CLOSE;
                sqe.fd = 0;
                sqe.file_index = f.fixed.map_or(0, |s| s + 1);
            }
        }
    })
}

impl FsCore {
    /// Keep the state of a chain beside each op slot, reopening into the slots of the registered table from `base`,
    /// which the host registered past its pool, one for each op slot.
    #[cfg_attr(not(feature = "net-server"), allow(dead_code))]
    pub(crate) fn enable_chains(&mut self, base: u32) {
        self.chains = Some(Chains {
            base,
            entries: (0..self.ops.len()).map(|_| ChainEntry::new()).collect(),
            stats: (0..self.ops.len()).map(|_| UnsafeCell::new(zeroed_statx())).collect(),
        });
    }

    /// Stage `chain` as `pers` ([`FsConn::chain`]).
    pub(crate) fn submit_chain(&mut self, eng: &mut Engine, pers: u16, chain: Chain, waiter: FsWaiter) {
        let Chain {
            file,
            reopen,
            truncate,
            sets,
            statx,
            sync,
            through_proc,
        } = chain;
        let file = file.fd;
        // A refusal gives the values back in the order of their places ([`FsCore::chain_done`]).
        let values_of = |sets: [Option<(&'static CStr, Vec<u8>)>; Chain::SETS]| {
            sets.into_iter().flatten().map(|(_, value)| value).collect()
        };
        let empty =
            reopen.is_none() && truncate.is_none() && sets.iter().all(Option::is_none) && statx.is_none() && !sync;
        let opened = reopen.is_some() || truncate.is_some() || sync;
        if self.chains.is_none() || pers == 0 || empty || through_proc && opened {
            self.refuse(eng, waiter, Errno::EINVAL, true, values_of(sets), Some(file));
            return;
        }
        let dir = match reopen.map(|_| self.proc_fd_dir()).transpose() {
            Ok(dir) => dir,
            Err(err) => {
                self.refuse(eng, waiter, err, false, values_of(sets), Some(file));
                return;
            }
        };
        let Some(op_slot) = self.pop_op() else {
            self.refuse(eng, waiter, Errno::EBUSY, true, values_of(sets), Some(file));
            return;
        };
        let waiter = self.park(op_slot, waiter);
        let raw_fd = file.as_raw_fd();
        let entry = &mut self.ops[op_slot as usize];
        let gen32 = entry.generation as u32;
        let e = &mut entry.state;
        e.state = FsOpState::InFlight { tag: TAG_CHAIN_END };
        e.waiter = Some(waiter);
        e.file = Some(file);
        // The kernel copies the path at prep, inside the enter that submits each link, as it copies a reopen's name,
        // and the file parked above keeps its number from being reused meanwhile.
        let proc_path = through_proc.then(|| e.park_proc_path(raw_fd));
        let reopen = reopen.zip(dir).map(|(r, dir)| {
            let (mut how, _) = r.access().how();
            // A slot of the registered table takes no close-on-exec flag (`__io_openat_prep` in
            // `io_uring/openclose.c`). The guard's `O_NONBLOCK` stays, since the chain closes the file itself.
            how.flags &= !(libc::O_CLOEXEC as u64);
            let how = e.how.insert(how) as *const RawOpenHow as u64;
            let open_pers = match r {
                Reopen::AsCaller(_) => pers,
                Reopen::AsRing(_) => 0,
            };
            (dir, e.park_fd_name(raw_fd), how, open_pers)
        });
        let chains = self.chains.as_mut().expect("screened above");
        let fixed = reopen.map(|_| chains.base + op_slot);
        let stat = chains.stats[op_slot as usize].get();
        // SAFETY: the slot's last chain has ended, so no statx writes its buffer.
        unsafe { (*stat).stx_mask = 0 };
        let c = &mut chains.entries[op_slot as usize];
        c.names = [None; Chain::SETS];
        c.values = Default::default();
        c.pending = 0;
        for (place, set) in sets.into_iter().enumerate() {
            let Some((name, value)) = set else {
                continue;
            };
            c.names[place] = Some(name);
            c.pending |= 1 << place;
            match place {
                0 => e.value = Some(value),
                _ => c.values[place - 1] = Some(value),
            }
        }
        c.res = [NOT_RAN; RESULTS];
        c.pers = pers;
        c.mask = statx.map_or(0, |m| m.bits());
        c.tail = true;
        c.statx = statx.is_some();
        c.sync = sync;
        c.reopens = reopen.is_some();
        c.proc = through_proc;
        c.refused = false;
        let mut steps = Steps::new();
        steps.push_if(reopen.is_some(), Step::Reopen);
        if truncate.is_some() {
            steps.push_if(true, Step::Truncate);
        } else {
            for &s in c.next_link().as_slice() {
                steps.push_if(true, s);
            }
        }
        c.end = steps.as_slice()[steps.len - 1];
        let fill = Fill {
            fixed,
            raw_fd,
            pers,
            set: c.set_operands(e.value.as_ref(), &steps),
            proc_path,
            stat: stat as u64,
            mask: c.mask,
            len: truncate.unwrap_or(0),
            reopen,
        };
        if let Err(err) = stage_link(eng, op_slot, gen32, steps.as_slice(), &fill) {
            // A refusal gives the values back in the order of their places, so those beside the slot join the op's.
            let mut bufs: Vec<Vec<u8>> = e.value.take().into_iter().collect();
            bufs.extend(c.values.iter_mut().filter_map(Option::take));
            e.bufs = bufs;
            self.fail_op(eng, op_slot, err);
        }
    }

    /// One completion of a chain. A step with more to come records its result, and the one that ends a link, its last
    /// or a failed reopen, stages the next link or ends the chain, emptying the slot a file was left in. The next link
    /// follows a size that worked and any set, the sets after it dropped when it failed.
    pub(super) fn on_chain_cqe(&mut self, eng: &mut Engine, tag: u8, op_slot: u32, gen32: u32, res: i32) -> ReapedFs {
        let live = self.ops.get(op_slot as usize).is_some_and(|entry| {
            entry.generation as u32 == gen32 && entry.state.state == (FsOpState::InFlight { tag: TAG_CHAIN_END })
        });
        let Some(chains) = self.chains.as_mut().filter(|_| live) else {
            return ReapedFs::None;
        };
        let slot = chains.base + op_slot;
        let stat = chains.stats[op_slot as usize].get() as u64;
        let c = &mut chains.entries[op_slot as usize];
        match tag {
            TAG_CHAIN_SET => {
                if let Some(i) = Step::Set(c.current).index() {
                    c.res[i] = res;
                }
                return ReapedFs::None;
            }
            TAG_CHAIN_SYNC => {
                if let Some(i) = ChainStep::Sync.index() {
                    c.res[i] = res;
                }
                return ReapedFs::None;
            }
            // A statx first in its link, or cancelled, or cancelled behind a cancelled step, posts with more to come.
            // Its buffer says whether it ran.
            TAG_CHAIN_STATX => return ReapedFs::None,
            // The reopen posts only when it failed, which ended the link and left the slot empty.
            TAG_CHAIN_REOPEN => {
                if let Some(i) = ChainStep::Reopen.index() {
                    c.res[i] = res;
                }
            }
            _ => {
                if let Some(i) = c.end.index() {
                    c.res[i] = res;
                }
                // Worked out before a later link moves `end` on, so a refused stage of that link empties the slot.
                let left = c.reopens && !(c.end == Step::Close && res == 0);
                let goes_on = match c.end {
                    Step::Truncate => res == 0,
                    Step::Set(_) => {
                        if res != 0 {
                            c.pending = 0;
                        }
                        true
                    }
                    _ => false,
                };
                let steps = if goes_on { c.next_link() } else { Steps::new() };
                if steps.len > 0 {
                    c.end = steps.as_slice()[steps.len - 1];
                    let e = &self.ops[op_slot as usize].state;
                    let fill = Fill {
                        fixed: c.reopens.then_some(slot),
                        raw_fd: e.file.as_ref().map_or(-1, |f| f.as_raw_fd()),
                        pers: c.pers,
                        set: c.set_operands(e.value.as_ref(), &steps),
                        proc_path: c.proc.then_some(e.name.as_ptr() as u64),
                        stat,
                        mask: c.mask,
                        len: 0,
                        reopen: None,
                    };
                    match stage_link(eng, op_slot, gen32, steps.as_slice(), &fill) {
                        Ok(()) => return ReapedFs::None,
                        Err(err) => {
                            c.refused = true;
                            for i in steps.as_slice().iter().filter_map(|s| s.index()) {
                                c.res[i] = -(err as i32);
                            }
                        }
                    }
                }
                if left {
                    // Nothing can be done with a slot that will not empty but leave it, and the next reopen into it
                    // drops what it holds (`io_install_fixed_file` in `io_uring/filetable.c`).
                    let _ = eng.ring.clear_file(slot);
                }
            }
        }
        let Some(completed) = self.take_op(TAG_CHAIN_END, op_slot, gen32) else {
            return ReapedFs::None;
        };
        let Completed { waiter, value, .. } = completed;
        // The callback reads the rest out of the chain's entry by the slot ([`FsCore::chain_done`]).
        let mut done = FsDone::failed(Errno::EIO);
        done.result = Ok(op_slot as i32);
        done.value = value;
        match waiter {
            Some(FsWaiter::Embedded { owner, cb, .. }) => ReapedFs::Embedded(
                match cb {
                    Callback::Boxed(cb) => ReapedCb::Boxed(cb),
                    Callback::Parked => ReapedCb::Parked { slot: op_slot },
                    Callback::Staged => match self.cbs.unstage() {
                        Some(cb) => ReapedCb::Boxed(cb),
                        None => return ReapedFs::None,
                    },
                },
                done,
                owner,
            ),
            _ => ReapedFs::None,
        }
    }

    /// What a chain answered, from the [`FsDone`] its reap or its refusal gave and, for a reap, the entry beside its op
    /// slot. `present` has a bit for each [`ChainStep`] the chain had, which a refusal answers for.
    ///
    /// A reap gives the value of the first place in the op's value field and takes the others out of the entry. A
    /// refusal gives every value in its buffers, in the order of their places.
    fn chain_done(&mut self, done: FsDone, present: u8) -> ChainDone {
        let has = |step: ChainStep| step.index().is_some_and(|i| present & (1 << i) != 0);
        let mut out = ChainDone {
            res: [NOT_RAN; RESULTS],
            stat: zeroed_statx(),
            refused: done.was_refused(),
            values: Default::default(),
        };
        match (done.result, &mut self.chains) {
            (Ok(op_slot), Some(chains)) if !out.refused => {
                let c = &mut chains.entries[op_slot as usize];
                out.res = c.res;
                // SAFETY: every link of the chain has posted its last completion, so no statx writes the buffer.
                out.stat = unsafe { *chains.stats[op_slot as usize].get() };
                out.refused = c.refused;
                for (place, value) in c.values.iter_mut().enumerate() {
                    out.values[place + 1] = value.take();
                }
                if has(ChainStep::Set(0)) {
                    out.values[0] = Some(done.into_value());
                }
            }
            (result, _) => {
                let err = result.err().unwrap_or(Errno::EIO);
                for (i, res) in out.res.iter_mut().enumerate() {
                    if present & (1 << i) != 0 {
                        *res = -(err as i32);
                    }
                }
                let mut values = done.into_bufs().into_iter();
                for (place, value) in out.values.iter_mut().enumerate() {
                    if has(ChainStep::Set(place)) {
                        *value = values.next();
                    }
                }
            }
        }
        out
    }
}

impl<'a> FsConn<'a> {
    /// Run the steps of `chain` as `who`, as links of io_uring. Fire `on_done` once its last completion arrives, with
    /// what each step answered ([`ChainDone::step`]) and the statx ([`ChainDone::stat`]).
    ///
    /// A failed step lets every later one run, the fsync and the close among them, with three exceptions. A failed
    /// reopen ends the chain. A failed `ftruncate` keeps the rest from running, so a refused size sets nothing. A
    /// failed set keeps the sets after it from running. A reopen checks as [`FsConn::reopen_proc`] says. A failed
    /// statx is seen only as a missing [`ChainDone::stat`].
    ///
    /// It runs only on a ring of a server with
    /// [`fs_chain_slots`](crate::net::server::ServerConfig::fs_chain_slots), and is refused with a marked `EINVAL`
    /// elsewhere, as it is with no step, or [`Chain::through_proc`] with a reopen, a size or an fsync. A full op table
    /// refuses it with a marked `EBUSY`, as it refuses any op.
    pub fn chain<F>(&mut self, who: Personality, chain: Chain, on_done: F)
    where
        F: FnOnce(ChainDone, &mut FsConn<'_>) + 'static,
    {
        let bit = |step: ChainStep, has: bool| step.index().map_or(0, |i| u8::from(has) << i);
        let mut present = bit(ChainStep::Reopen, chain.reopen.is_some())
            | bit(ChainStep::Truncate, chain.truncate.is_some())
            | bit(ChainStep::Sync, chain.sync)
            | bit(ChainStep::Close, chain.reopen.is_some());
        for (place, set) in chain.sets.iter().enumerate() {
            present |= bit(ChainStep::Set(place), set.is_some());
        }
        let w = self.waiter(move |done: FsDone, conn: &mut FsConn<'_>| {
            let done = conn.fs.chain_done(done, present);
            on_done(done, conn)
        });
        self.fs.submit_chain(self.eng, who.0, chain, w);
    }
}

#[cfg(all(test, not(loom)))]
mod tests;
