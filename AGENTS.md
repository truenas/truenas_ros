# Working in this repo

## Charter

- The runtime dependencies are `libc` and `bitflags`. The MSRV is 1.100.1.
- A new runtime dependency is a design decision. `Cargo.toml` justifies the
  optional `httparse`, `openssl` and `truenas_thread` dependencies.
- `fuzz/` and `truenas_api_client/` are separate workspaces that do not count
  against these rules and need not hold the MSRV.
- Every feature must build alone. The gate checks this by running clippy over
  `--all-targets` for each feature.
- Expose internals to fuzz targets through a `#[cfg(feature = "__fuzz")] pub
  mod fuzz` module beside the code instead of widening real visibility.
- A size that comes from one protocol's framing belongs in a `ServerConfig`
  field with a neutral default because `net`, `uring` and `uring_fs` serve
  more than one protocol.
- Add no compatibility code for consumers that do not exist.

## Layout

- `src/sync_fs/` holds the blocking syscalls.
- `src/uring/` holds the io_uring engine.
- `src/uring_fs/` holds the async fs reactor and the credential broker.
- `src/net/` holds the reactor with its server and client roles.
- `src/http/` holds the HTTP/1.1 codec.
- `src/ws/` holds the WebSocket client codec.
- The reference trees are the `truenas/linux` and `truenas/zfs` forks.
- `ci.yml` runs unprivileged with a low fd limit. Use `ulimit -Sn 1024` to
  reproduce its failures.
- `qemu-test.yml` boots a TrueNAS kernel with ZFS in a VM as root. It is the
  authority for privileged behaviour, ZFS, mounts, file handles and io_uring.

## Settled decisions

Do not change these without a new reason. Each line names the code where its
reasoning lives.

### Files and credentials

- Do not `fchmod` on the shutil ACL path (`copy_permissions`).
- Metadata writes take a real descriptor. Never work around an `O_PATH`
  refusal with `fchmodat2(AT_EMPTY_PATH)` or `/proc/self/fd` (`fchmod_fd`).
- Reads and reopens through `/proc/thread-self/fd` are allowed
  (`FsConn::fgetxattr_proc`, `FsConn::reopen_proc`).
- An xattr may be set through `/proc/thread-self/fd` on a file held `O_PATH`
  that cannot be opened, such as a symlink, since the set answers for itself
  and no other metadata rides on it (`fsetxattr_proc`).
- `copytree` refuses the mode of a socket or a device node (`guard`).
- `query_tree` skips only `EACCES`, `EPERM` and `ENOENT` (`is_subtree_skip`).
- `CredBroker::spawn` runs before any thread exists. Its forked child never
  allocates.
- A process keeps `CAP_SETUID` and `CAP_SETGID` past the broker's spawn only
  where it asked to (`CredBroker::spawn_keeping_setid`).
- A root personality's effective capabilities are always written and never
  inherited (`set_effective_caps`).
- `cmp_path_bytes` must stay a total order.

### File-body replies

- Bound a body's range in `begin_file_reply` and never in the submit path.
- A second `ReplyFile` queues behind the first instead of closing the
  connection.
- The head of a file body of at most 64 KiB that fits one read waits for that
  read so that both leave in one send (`HEAD_WAIT_MAX`). A read that does not
  go out does not hold the head back (`install_file_reply`).
- A full op table parks a body read and refuses a handler op with a marked
  `EBUSY`. Leased writes are refused rather than parked.
- Count both kinds of retiring wall-clock slot (`WallClock`).
- Every submit refusal goes through `FsCore::refuse`. Its drain always runs.
- `fs_ops + pool_size <= MAX_POOL` comes from the 24-bit slot field
  (`user_data::SLOT_MASK`).
- Dropping a stranded body also drops every reply queued behind it
  (`drop_queued_file_reply`).
- `FileTail::parked` changes only on push and pop.

### Buffer pools

- Never gate a submit on a free buffer count. Handle a shortage only at
  `-ENOBUFS` (`recv_buffer_shortage`, `on_pump_read`).
- The first recv shortage of a loop turn grows the pool even when buffers
  look free (`BufPool::grow_recv`). Buffers that earlier completions in the
  same batch gave back hide the shortage.
- `post` never writes `resv` because entry zero's `resv` is the ring tail.
- A completion with `IORING_CQE_F_BUFFER` returns its buffer on every path
  (`requeue_body_bid`).
- A short leased write returns `Err(EIO)` and never `Ok(n)`
  (`pwritev2_from`).
- A placed body never takes a pool buffer.
- Do not gather one message from several pool buffers.
- A failed drain leaks the pool because the kernel can still name its buffers
  (`drain_or_leak`).
- A leased write holds its recv buffer until its last completion
  (`LeaseHold`).
- The held-bytes count is exact because each holder removes exactly what it
  added (`Ticket`, `Home`).
- At `held_cap` a message waits once in a queue that reads and consumer turns
  share (`read_waits`, `HeldBack`).

### Clocks and requests

- No op carries its own timer because one sweep per ring checks every clock
  (`on_sweep`).
- Deadlines are stamped from a fresh clock reading (`arm_now`). The sweep
  compares them with the turn's reading.
- An idle read that owes a reply is not idle (`owes_reply`).
- Idle means that the framer has no message under way
  (`Framing::MoreInMessage`) rather than that the buffer is empty.
- The receipt budget runs from a message's first non-idle read to its
  delivery from the wire. A read that waited at `held_cap` gets a new budget
  when it continues.
- `validate` refuses `max_receipt_time <= request_timeout`.
- A send that its clock cut short resumes only if the peer acknowledged data
  since the last cut (`on_send_probe`). Bytes that the local socket took do
  not count. A send that finishes in time clears the last cut. On kTLS and
  unix sockets the probe cannot answer, and a cut send resumes while it copies
  bytes.
- `close_conn` must cancel every standalone timer. Today the only one is
  `RecvRetry`.
- A redelivery owns neither the frame nor the budget (`Delivery`).
- A deferred stream open sends the withheld `100 Continue` when it resumes
  (`StreamPark::expect_interim`).

### Rings and threads

- A completion that another ring posts is not counted in flight
  (`TAG_POSTED`).
- A connection moves to another ring before its peer fetch and its accept
  handler run.
- A peer's pidfd is read and closed before the accept handler runs, and a ring
  has at most `PIDFD_FETCHES` of them in flight, because each is a descriptor
  of the process where the socket is a direct one.
- A pidfd fetch that the kernel refuses sheds its connection. One whose
  process has been reaped delivers it with `ESRCH` in its cgroup and its
  namespaces (`PeerProcess`).
- A peer's process is read again by the number that pidfs gives it and not
  through a kept pidfd, which would be a descriptor for each connection
  (`PeerProcess::reread`).
- `ENODATA` stands for a field of a peer's process that the server did not ask
  for (`PeerProcess`).
- Only a hand-off send that worked closes the sender's slot.
- `WorkerPool::drop` waits one total deadline and then detaches
  (`ShutdownClock`).
- `ON_POOL_WORKER` holds the pool's identity rather than a bare flag.
- A lane with no thread answers `EAGAIN` because no lane runs a job on the
  loop.
- Write-lane threads drop `CAP_FSETID` before their first write.
- A job of the caller lane runs as the user it is given, so it may take a
  name where a job of another pool may not (`FsConn::offload_as`).
- Only the ring submits to the caller lane, and its jobs start no thread. A
  thread keeps the credentials of the one that made it.
- `SingleFlight::get_or_try_init` must take the map lock before its fast
  path.

## Kernel and ZFS

- Check any change under `src/uring/`, `src/uring_fs/`, `src/sync_fs/` or
  `src/mount/` against the kernel and ZFS that the product ships.
- The floor is Linux 6.18. Probe or gate anything that needs a later release.
  A finding that only reproduces below the floor is not a finding.
- `.github/trains.json` in the ZFS fork pairs each ZFS branch with its kernel.
  Confirm with `git log -1` that a reference tree is at that revision before
  you cite it.
- Cite kernel and ZFS behaviour by function and file. Read ZFS property
  defaults from `module/zcommon/zfs_prop.c`.
- Prove privileged and ZFS behaviour in the QEMU job because a tmpfs pass
  proves nothing about `aclmode`, mounts or `open_by_handle_at`.

## Loom

- Test a cross-thread protocol with a loom model rather than with timing.
- Models live in `loom_tests` modules, are named `loom_*` and compile only
  under `--cfg loom`.
- A model drives the shipping code rather than a copy of it. Check a model by
  weakening the production ordering and watching the model fail.
- Loom has no `OnceLock`, no timeouts and no clocks (`src/sync.rs`).
  `loom::MAX_THREADS` is 5 including main.
- A test module that builds a ring or runs real threads is
  `#[cfg(all(test, not(loom)))]`.
- Shared types come from `crate::sync` and never from `std::sync`.
- The loom lane asserts the model count (`MODELS` in `ci.yml`) because a
  filter that matches nothing still exits 0.

## Fuzzing

- Do not commit a corpus other than the existing `fuzz/corpus/http_*`.
- Put regressions in `cargo test` beside the code.
- Put token hints in `fuzz/dicts/*.dict`. Its parser understands only `\\`,
  `\"` and `\xAB` and silently ignores a file that contains `\r` or `\n`.
- A target asserts a property rather than only the absence of a panic. Show
  that a new target bites.

## Tests

- Do not exhaust a process-wide resource like the fd table because the tests
  in one binary share a process.
- Gate a skip with a `TRUENAS_ROS_REQUIRE_*` variable that CI sets.
- Prove that a test bites by breaking what it guards, watching it fail and
  then restoring it.
- Each added test must catch a defect that no other test catches.
- A guard made of `debug_assert` and `if` needs a test for each build. The
  release test checks the effect of the `if`.
- Make a skip loud or gated when the environment hides a failure. Root is
  never denied by DAC. A high fd limit hides descriptor leaks. A container
  blocks `open_by_handle_at`.

## Reviews

- External reviews run again after a merge. Fix each finding above LOW or
  answer it in the code with its reason.
- Check each finding and each proposed patch against the source.

## Commits

- Write a terse subject and wrap the body at 72 columns.
- Add no attribution trailers, tool names or model names.
- Say what changed and why it was wrong. Do not describe the review or the
  agent.
- Make one commit per logical change.
- Write commit messages and pull request descriptions in the same plain style
  as comments.

## Comments

- Write few comments. Write a comment only for complex logic or a decision
  that is not clear.
- Use plain words.
- Keep each thought in one complete sentence rather than breaking it into
  short sentences or fragments.
- Do not glue separate thoughts into one sentence with commas, colons or
  semicolons.
- Leave out asides and clauses that the reader does not need.
- Do not write a comment that only restates the code, such as a doc comment
  that repeats an item's name, signature or body. Leave a private item or a
  test without a doc comment when the doc could only restate it.
- Leave out history and figures from a single run.
- A `// SAFETY:` comment gives only the reason that the block is sound.
- Do not name a consumer of the crate.
- Wrap code and comments at 120 columns and Markdown at 80.

## Splitting files

- Split a file past 1,500 lines in a commit of its own.
- A split only moves code. Names, paths, test names, test counts, `MODELS`,
  `MIRI_TESTS` and `MIRI_HTTP_TESTS` stay the same.

## The gate

Run this before you report work as done. Report each failure with its output
and name any step you skipped.

```sh
cargo fmt --all --check
cargo fmt --all --check --manifest-path fuzz/Cargo.toml
cargo fmt --all --check --manifest-path truenas_api_client/Cargo.toml
cargo clippy --all-features --all-targets -- -D warnings
cargo clippy --release --all-features --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --all-features --no-deps

export TRUENAS_ROS_REQUIRE_IO_URING=1 TRUENAS_ROS_REQUIRE_PYTHON=1 \
       TRUENAS_ROS_REQUIRE_BTIME=1 TRUENAS_ROS_REQUIRE_KTLS=1
cargo test --all-features --no-fail-fast
cargo test --release --all-features --no-fail-fast

MODELS=$(sed -n 's/^ *MODELS: "\([0-9]*\)"$/\1/p' .github/workflows/ci.yml)
.github/workflows/scripts/counted-cargo-test.sh "$MODELS" loom -- \
  env RUSTFLAGS="--cfg loom" cargo test --lib --all-features loom_
RUSTFLAGS="--cfg loom" cargo clippy --all-targets --all-features -- -D warnings

(cd fuzz && cargo +nightly fuzz build)

cargo "+$(sed -n 's/^rust-version = "\(.*\)"/\1/p' Cargo.toml)" \
  check --all-features --all-targets

# Keep this list in step with the feature-matrix job in ci.yml.
cargo clippy --no-default-features --all-targets -- -D warnings
for f in sync-fs xattr mount acl fhandle fanotify fsiter idmap shutil \
         configfile audit log secrets signal uring net-core net-server \
         net-client net-client-starttls net-client-udp net-client-async \
         net-server-readers uring-fs http ws __fuzz; do
  cargo clippy --no-default-features --features "$f" \
    --all-targets -- -D warnings || exit 1
done

# The `loop` feature's driver, its suite and its examples compile only with
# the feature on, so the default-feature lines never see them.
(cd truenas_api_client \
  && cargo clippy --all-targets -- -D warnings \
  && cargo clippy --release --all-targets -- -D warnings \
  && cargo clippy --all-features --all-targets -- -D warnings \
  && cargo clippy --release --all-features --all-targets -- -D warnings \
  && cargo test --no-fail-fast \
  && cargo test --release --no-fail-fast \
  && cargo test --all-features --no-fail-fast \
  && cargo test --release --all-features --no-fail-fast \
  && RUSTDOCFLAGS="-D warnings" cargo doc --no-deps \
  && RUSTDOCFLAGS="-D warnings" cargo doc --all-features --no-deps \
  && cargo "+$(sed -n 's/^rust-version = "\(.*\)"/\1/p' Cargo.toml)" \
       check --all-targets \
  && cargo "+$(sed -n 's/^rust-version = "\(.*\)"/\1/p' Cargo.toml)" \
       check --all-features --all-targets)
```

- A lone ring-setup `ENOMEM` under `REQUIRE_IO_URING` comes from the machine.
  Run the test again before you believe it.
- CI also runs `miri.yml`. A new Miri test needs a bump to `MIRI_TESTS`, or to
  `MIRI_HTTP_TESTS` for a test under `http::protocol::`. A new loom model needs
  a bump to `MODELS`.
