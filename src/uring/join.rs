//! Why a task, or a job that a loop offloaded, produced no output. The fs reactor's tasks and the client loop's jobs
//! share it.

/// Why a task, or a job that a loop offloaded, produced no output.
#[derive(Debug)]
#[non_exhaustive]
pub enum JoinError {
    /// The task or the job panicked. The payload is what it unwound with, as [`catch_unwind`](std::panic::catch_unwind)
    /// yields it.
    ///
    /// **Keep panic-on-drop guards out of task state.** The poll's unwind drops the future's state, and a `Drop` that
    /// panics during an unwind aborts the process before any guard in this crate can run.
    Panic(Box<dyn std::any::Any + Send>),
    /// The task produced no output and never will, since it was dropped at teardown, or a task handle's `spawn` called
    /// out of turn in a release build never ran its body.
    Dropped,
    /// This handle already yielded the task's output, so the caller polled a resolved handle.
    Consumed,
    /// No worker thread could take a client loop's job, so it never ran. The loop does not run it on its own thread,
    /// where a job that blocks would stall everything else on the loop.
    Refused,
}

impl std::fmt::Display for JoinError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            JoinError::Panic(_) => f.write_str("the task or the job panicked"),
            JoinError::Dropped => f.write_str("the task produced no output and never will"),
            JoinError::Consumed => f.write_str("this join handle was already consumed"),
            JoinError::Refused => f.write_str("no worker thread could take the job"),
        }
    }
}

impl std::error::Error for JoinError {}
