//! Descriptors the server watches for readability on its own ring, with a callback run for each wake. This is the hook
//! through which another loop runs on the server's thread, such as a client loop polled through its ring
//! (`ClientLoop::turn_ready`).
//!
//! Each reader is one multishot `POLL_ADD` on a duplicate of the descriptor, tagged outside the stream vocabulary
//! ([`TAG_READER`](crate::uring::user_data::TAG_READER)), so the server routes its completions before the stream
//! `match`. A reader is armed again when the kernel ends its multishot, and an `ASYNC_CANCEL` removes it. Its slot
//! stays taken until the poll's last completion, so a late completion cannot reach the slot's next reader.

use crate::errno;
use crate::uring::engine::Engine;
use crate::uring::sys::{IORING_CQE_F_MORE, IORING_OP_ASYNC_CANCEL, IORING_OP_POLL_ADD, IoUringCqe};
use crate::uring::user_data::{TAG_READER, TAG_READER_CANCEL, pack_raw, unpack_raw};
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd, RawFd};

/// `IORING_POLL_ADD_MULTI`, in `sqe.len`: keep the poll armed across completions.
const IORING_POLL_ADD_MULTI: u32 = 1;

/// A descriptor that [`Server::add_reader`](super::Server::add_reader) watches, for
/// [`remove_reader`](super::Server::remove_reader).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ReaderId {
    idx: u32,
    generation: u32,
}

struct Reader {
    /// The reader's own duplicate, so a caller that closes its descriptor cannot leave the poll on a number that
    /// another descriptor then takes.
    fd: OwnedFd,
    /// `None` once the reader is being removed, which drops the callback at once.
    on_ready: Option<Box<dyn FnMut() -> bool>>,
    /// Whether the poll is in flight, so a poll that the kernel ended is armed again, and a removal knows to cancel.
    armed: bool,
}

struct ReaderSlot {
    generation: u32,
    reader: Option<Reader>,
}

/// The server's readers.
#[derive(Default)]
pub(super) struct Readers {
    slots: Vec<ReaderSlot>,
}

impl Readers {
    /// Watch `fd` and run `on_ready` whenever it reads ready, until it answers `false`.
    pub(super) fn add(
        &mut self,
        eng: &mut Engine,
        fd: BorrowedFd<'_>,
        on_ready: Box<dyn FnMut() -> bool>,
    ) -> errno::Result<ReaderId> {
        let fd = fd
            .try_clone_to_owned()
            .map_err(|e| errno::Errno::from_raw(e.raw_os_error().unwrap_or(libc::EIO)))?;
        let idx = match self.slots.iter().position(|s| s.reader.is_none()) {
            Some(idx) => idx,
            None => {
                self.slots.push(ReaderSlot {
                    generation: 0,
                    reader: None,
                });
                self.slots.len() - 1
            }
        };
        let idx = u32::try_from(idx).map_err(|_| errno::Errno::ENOSPC)?;
        let generation = self.slots[idx as usize].generation;
        arm(eng, idx, generation, fd.as_raw_fd())?;
        self.slots[idx as usize].reader = Some(Reader {
            fd,
            on_ready: Some(on_ready),
            armed: true,
        });
        Ok(ReaderId { idx, generation })
    }

    /// Stop watching `id`. Its callback drops at once and runs no more. Answers whether `id` was being watched.
    pub(super) fn remove(&mut self, eng: &mut Engine, id: ReaderId) -> bool {
        let Some(slot) = self.slots.get_mut(id.idx as usize) else {
            return false;
        };
        if slot.generation != id.generation {
            return false;
        }
        let armed = {
            let Some(reader) = slot.reader.as_mut() else {
                return false;
            };
            if reader.on_ready.take().is_none() {
                return false;
            }
            reader.armed
        };
        if !armed {
            free(slot);
            return true;
        }
        cancel(eng, id.idx, id.generation);
        true
    }

    /// One completion of a reader's poll or of its cancel.
    pub(super) fn on_cqe(&mut self, eng: &mut Engine, cqe: &IoUringCqe) -> errno::Result<()> {
        let (tag, idx, generation) = unpack_raw(cqe.user_data);
        if tag == TAG_READER_CANCEL {
            return Ok(());
        }
        let Some(slot) = self.slots.get_mut(idx as usize) else {
            return Ok(());
        };
        if slot.generation != generation {
            return Ok(());
        }
        let (ended, fd) = {
            let Some(reader) = slot.reader.as_mut() else {
                return Ok(());
            };
            let more = cqe.flags & IORING_CQE_F_MORE != 0;
            if cqe.res > 0
                && let Some(on_ready) = reader.on_ready.as_mut()
                && !on_ready()
            {
                reader.on_ready = None;
                if more {
                    cancel(eng, idx, generation);
                }
            }
            if more {
                return Ok(());
            }
            reader.armed = false;
            // Removed, or a poll the kernel refused.
            (reader.on_ready.is_none() || cqe.res < 0, reader.fd.as_raw_fd())
        };
        if ended {
            free(slot);
            return Ok(());
        }
        // The kernel ends a multishot poll on its own, and a reader is watched until it is removed.
        arm(eng, idx, generation, fd)?;
        if let Some(reader) = slot.reader.as_mut() {
            reader.armed = true;
        }
        Ok(())
    }
}

/// Arm the multishot poll of reader `idx`.
fn arm(eng: &mut Engine, idx: u32, generation: u32, fd: RawFd) -> errno::Result<()> {
    eng.stage(pack_raw(TAG_READER, idx, generation), |sqe| {
        sqe.opcode = IORING_OP_POLL_ADD;
        sqe.fd = fd;
        sqe.len = IORING_POLL_ADD_MULTI;
        // `poll32_events` overlays `op_flags`.
        sqe.op_flags = libc::POLLIN as u32;
    })
}

/// Cancel the poll of reader `idx`. A cancel that the ring refuses leaves the poll armed with no callback. Its
/// completions are then dropped, and teardown cancels it with the rest.
fn cancel(eng: &mut Engine, idx: u32, generation: u32) {
    let target = pack_raw(TAG_READER, idx, generation);
    let _ = eng.stage(pack_raw(TAG_READER_CANCEL, idx, generation), |sqe| {
        sqe.opcode = IORING_OP_ASYNC_CANCEL;
        sqe.addr = target;
    });
}

/// Empty a reader's slot, bumping its generation so its stale completions find nothing.
fn free(slot: &mut ReaderSlot) {
    slot.reader = None;
    slot.generation = slot.generation.wrapping_add(1);
}
