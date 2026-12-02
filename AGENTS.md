# Working in this repo

## Charter

- Runtime dependencies are `libc` and `bitflags`. The MSRV is 1.98.1.
- A new runtime dependency is a design decision. Two optional ones exist.
  `httparse` serves the `http` and `ws` codecs. `openssl` serves the `ws`
  handshake digest. `Cargo.toml` gives the reasons.
- `fuzz/` and `truenas_api_client/` are separate workspaces. They do not count
  against these rules and need not hold the MSRV.
- Every feature builds alone. The gate checks this with clippy over
  `--all-targets`.
- Expose internals to fuzz targets through a `#[cfg(feature = "__fuzz")] pub
  mod fuzz` module beside the code. Do not widen real visibility.
- `net`, `uring` and `uring_fs` serve more than one protocol. A size that
  comes from one protocol's framing is a `ServerConfig` field with a neutral
  default.
- Add no compatibility code for consumers that do not exist.

## Layout

- `src/sync_fs/`: blocking syscalls.
- `src/uring/`: the io_uring engine.
- `src/uring_fs/`: the async fs reactor and the credential broker.
- `src/net/`: the reactor and the server and client roles.
- `src/http/`: the HTTP/1.1 codec. `src/ws/`: the WebSocket client codec.
- Reference trees: the `truenas/linux` and `truenas/zfs` forks.
- `ci.yml` runs unprivileged. Its fd limit is low. Reproduce a failure there
  with `ulimit -Sn 1024`.
- `qemu-test.yml` boots a TrueNAS kernel in a VM as root with ZFS. It is the
  authority for privileged behaviour, ZFS, mounts, file handles and io_uring.

## Settled decisions

Do not change these without a new reason. The reasoning is at the code each
line names.

### Files and credentials

- Do not `fchmod` on the shutil ACL path (`copy_permissions`).
- Metadata writes take a real descriptor. Do not work around an `O_PATH`
  refusal with `fchmodat2(AT_EMPTY_PATH)` or `/proc/self/fd` (`fchmod_fd`).
- Reads and reopens through `/proc/thread-self/fd` are allowed
  (`FsConn::fgetxattr_proc`, `FsConn::reopen_proc`).
- `copytree` refuses the mode of a socket or a device node (`guard`).
- `query_tree` skips only `EACCES`, `EPERM` and `ENOENT` (`is_subtree_skip`).
- `CredBroker::spawn` runs before any thread exists. The forked child does not
  allocate.
- The effective capabilities of a root personality are written. They are
  never inherited (`set_effective_caps`).
- `cmp_path_bytes` must stay a total order.

### File-body replies

- Bound the range of a body in `begin_file_reply`. Never bound it in the
  submit path.
- A second `ReplyFile` queues. It does not close the connection.
- A full op table parks a body read. It refuses a handler op with a marked
  `EBUSY`. Do not park leased writes.
- Count both kinds of retiring wall-clock slot (`WallClock`).
- Every submit refusal goes through `FsCore::refuse`. Its drain always runs.
- `fs_ops + pool_size <= MAX_POOL` comes from the 24-bit slot field
  (`user_data::SLOT_MASK`).
- Dropping a stranded body drops all replies queued behind it
  (`drop_queued_file_reply`).
- `FileTail::parked` is set on push and cleared on pop only.

### Buffer pools

- Do not gate a submit on a free buffer count. Handle a shortage at
  `-ENOBUFS` only (`recv_buffer_shortage`, `on_pump_read`).
- `post` never writes `resv`. The `resv` of entry zero is the ring tail.
- A completion with `IORING_CQE_F_BUFFER` returns its buffer on every path
  (`requeue_body_bid`).
- A short leased write is `Err(EIO)`, never `Ok(n)` (`pwritev2_from`).
- A placed body never takes a pool buffer.
- Do not gather one message from several pool buffers.
- A failed drain leaks the pool. The kernel can still name its buffers
  (`drain_or_leak`).
- A leased write holds its recv buffer until its last completion
  (`LeaseHold`).
- The count of held bytes is exact. Each holder removes what it added
  (`Ticket`, `Home`).
- At `held_cap` a message waits once. Reads and consumer turns share one queue
  (`read_waits`, `HeldBack`).

### Clocks and requests

- One sweep per ring checks all clocks. No op carries a timer (`on_sweep`).
- Stamps read the clock. The sweep uses the reading of the turn (`arm_now`).
- An idle read that owes a reply is not idle (`owes_reply`).
- Idle means that the framer has no message under way
  (`Framing::MoreInMessage`). It does not mean an empty buffer.
- The receipt budget starts at the first non-idle read of a message. A
  delivery from the wire ends it. A read that waits at `held_cap` gets a new
  budget when it continues.
- `validate` refuses `max_receipt_time <= request_timeout`.
- `close_conn` cancels every standalone timer. Today that is `RecvRetry`.
- A redelivery owns neither the frame nor the budget (`Delivery`).
- A deferred stream open sends the withheld `100 Continue` on resume
  (`StreamPark::expect_interim`).

### Rings and threads

- A completion that another ring posts is not counted in flight
  (`TAG_POSTED`).
- A connection moves to another ring before its peer fetch and its accept
  handler.
- Only a hand-off send that worked closes the slot of the sender.
- `WorkerPool::drop` waits one total deadline and then detaches
  (`ShutdownClock`).
- `ON_POOL_WORKER` holds the identity of the pool, not a flag.
- No lane runs a job on the loop. A lane with no thread answers `EAGAIN`.
- Write-lane threads drop `CAP_FSETID` before their first write.
- `SingleFlight::get_or_try_init` takes the map lock before its fast path. Do
  not move the fast path above the lock.

## Kernel and ZFS

- Check any change under `src/uring/`, `src/uring_fs/`, `src/sync_fs/` or
  `src/mount/` against the kernel and ZFS that the product ships.
- The floor is Linux 6.18. Probe or gate a feature that needs a later
  release. A finding below the floor is not a finding.
- `.github/trains.json` in the ZFS fork pairs each ZFS branch with its
  kernel. Confirm the tree is at that revision with `git log -1`.
- Cite kernel and ZFS behaviour by function and file. Read ZFS property
  defaults from `module/zcommon/zfs_prop.c`.
- Prove privileged and ZFS behaviour in the QEMU job. A tmpfs pass proves
  nothing about `aclmode`, mounts or `open_by_handle_at`.

## Loom

- Test a cross-thread protocol with a loom model, not with timing.
- Models live in `loom_tests` modules. They are named `loom_*` and compile
  only under `--cfg loom`.
- A model drives the shipping code. Do not copy the code into the model. To
  check a model, weaken the production ordering and watch the model fail.
- Loom has no `OnceLock`, no timeouts and no clocks (`src/sync.rs`).
  `loom::MAX_THREADS` is 5, main included.
- A test module that builds a ring or runs real threads is
  `#[cfg(all(test, not(loom)))]`.
- Shared types come from `crate::sync`, never from `std::sync`.
- The loom lane asserts the model count (`MODELS` in `ci.yml`). A filter that
  matches nothing exits 0.

## Fuzzing

- Do not commit a corpus. `fuzz/corpus/http_*` is the only exception.
- Put regressions in `cargo test` beside the code.
- Put token hints in `fuzz/dicts/*.dict`. The parser knows only `\\`, `\"`
  and `\xAB`. A `\r` or `\n` makes it ignore the file.
- A target asserts a property, not only the absence of a panic. Prove that a
  new target bites.

## Tests

- Do not exhaust a process-wide resource like the fd table. Tests in one
  binary share a process.
- Gate a skip with a `TRUENAS_ROS_REQUIRE_*` variable that CI sets.
- Prove that a test bites. Break what it guards and watch it fail. Then
  restore it.
- Each added test must catch a defect that no other test catches.
- A guard made of `debug_assert` and `if` needs a test for each build. The
  release test checks the effect of the `if`.
- As root, DAC never denies. A high fd limit hides leaks. A container blocks
  `open_by_handle_at`. Make such skips loud or gated.

## Reviews

- External reviews run again after a merge.
- Fix each finding above LOW, or answer it in the code with its reason.
- Check each finding and each proposed patch against the source.

## Commits

- Write a terse subject. Wrap the body at 72 columns.
- Add no attribution trailers, tool names or model names.
- Say what changed and why it was wrong. Do not describe the review or the
  agent.
- Make one commit per logical change.
- Write commit messages and pull request descriptions in ASD-STE100. Use
  plain words.

## Comments

- Write few comments. Write a comment only for complex logic or a decision
  that is not clear.
- Write comments in ASD-STE100 Simplified Technical English. Use plain words.
- Do not repeat the code. Leave out history and figures from one run.
- A `// SAFETY:` comment gives only the reason that the block is sound.
- Do not name a consumer of the crate.
- Wrap code and comments at 120 columns. Wrap Markdown at 80.

## Splitting files

- Split a file past 1,500 lines in a commit of its own.
- A split only moves code. Names, paths, test names and test counts do not
  change. This includes `MODELS`, `MIRI_TESTS` and `MIRI_HTTP_TESTS`.

## The gate

Run this before you report work as done. Report each failure with its output.
Say which steps you skipped.

```sh
cargo fmt --all --check
cargo fmt --all --check --manifest-path fuzz/Cargo.toml
cargo fmt --all --check --manifest-path truenas_api_client/Cargo.toml
cargo clippy --all-features --all-targets -- -D warnings
cargo clippy --release --all-features --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --all-features --no-deps

export TRUENAS_ROS_REQUIRE_IO_URING=1 TRUENAS_ROS_REQUIRE_PYTHON=1 \
       TRUENAS_ROS_REQUIRE_BTIME=1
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
         net-client uring-fs http ws __fuzz; do
  cargo clippy --no-default-features --features "$f" \
    --all-targets -- -D warnings || exit 1
done

(cd truenas_api_client \
  && cargo clippy --all-targets -- -D warnings \
  && cargo clippy --release --all-targets -- -D warnings \
  && cargo test --no-fail-fast \
  && cargo test --release --no-fail-fast \
  && RUSTDOCFLAGS="-D warnings" cargo doc --no-deps \
  && cargo "+$(sed -n 's/^rust-version = "\(.*\)"/\1/p' Cargo.toml)" \
       check --all-targets)
```

- A lone ring-setup `ENOMEM` under `REQUIRE_IO_URING` comes from the machine.
  Run the test again before you believe it.
- CI also runs `miri.yml`. A new Miri test needs a bump to `MIRI_TESTS`. A new
  loom model needs a bump to `MODELS`.
