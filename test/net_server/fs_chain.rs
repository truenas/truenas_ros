use super::*;
use std::path::PathBuf;
use std::sync::OnceLock;
use truenas_ros::sync_fs::{Mode, OFlag, OpenHow, StatxMask, ZFS_SETATTR, ZfsSetattr};
use truenas_ros::uring_fs::{Anchor, Chain, ChainStep, Personality, Reopen, ReopenAccess};

/// A ZFS dataset to set on, or `None` to skip where `TRUENAS_ROS_REQUIRE_ZFS` allows it.
fn dataset() -> Option<PathBuf> {
    let ds = ["TRUENAS_ROS_POSIX_DATASET", "TRUENAS_ROS_NFS4_DATASET"]
        .iter()
        .filter_map(|v| std::env::var_os(v).map(PathBuf::from))
        .chain(["/POSIXACL", "/NFSV4ACL"].iter().map(PathBuf::from))
        .find(|d| d.is_dir());
    if ds.is_none() {
        assert!(
            std::env::var_os("TRUENAS_ROS_REQUIRE_ZFS").is_none(),
            "TRUENAS_ROS_REQUIRE_ZFS is set but no ZFS dataset is present"
        );
    }
    ds
}

/// Serve one request on a ring with or without the chain slots, whose handler opens `name` under `ds` `O_PATH` and
/// sets its mode to 0600 through a chain that reopens it, then answers what the chain gave.
fn serve_a_chain(ds: &Path, name: &'static std::ffi::CStr, fs_chain_slots: bool) -> Option<String> {
    let pers: Arc<OnceLock<Personality>> = Arc::new(OnceLock::new());
    let anchor = match Anchor::open(ds) {
        Ok(a) => a,
        Err(e) if should_skip(&e) => return None,
        Err(e) => panic!("anchor open: {e}"),
    };
    let pc = Arc::clone(&pers);
    let body = move |mut req: Request<'_, ()>| -> Response {
        let (deferred, permit) = req.responder.defer();
        let Some(mut fs) = req.fs.take() else {
            return Response::Close;
        };
        let who = *pc.get().expect("personality set before serving");
        fs.open(
            who,
            &anchor,
            name,
            OpenHow::new().flags(OFlag::O_PATH),
            move |done, fs| {
                let Some(file) = done.file() else {
                    return deferred.reply(echo_frame(format!("OPEN {:?}", done.result()).as_bytes()));
                };
                let set = ZfsSetattr::new().mode(Mode::S_IRUSR | Mode::S_IWUSR).to_bytes();
                let chain = Chain {
                    file,
                    reopen: Some(Reopen::AsCaller(ReopenAccess::Read)),
                    truncate: None,
                    sets: [Some((ZFS_SETATTR, set)), None, None],
                    statx: Some(StatxMask::MODE),
                    sync: true,
                    through_proc: false,
                };
                fs.chain(who, chain, move |done, _fs| {
                    let msg = format!(
                        "refused {} mode {:?} set {:?} sync {:?} close {:?}",
                        done.was_refused(),
                        done.stat().map(|s| format!("{:o}", s.mode() & 0o7777)),
                        done.step(ChainStep::Set(0)),
                        done.step(ChainStep::Sync),
                        done.step(ChainStep::Close),
                    );
                    deferred.reply(echo_frame(msg.as_bytes()));
                });
            },
        );
        Response::Defer(permit)
    };
    let protocol = Protocol {
        accept: |_: Incoming<'_>| Some(()),
        header: length_prefix_header::<()>(PrefixWidth::U32, Endian::Big, false),
        body,
    };
    let cfg = ServerConfig {
        pool_size: 16,
        fs_ops: 16,
        fs_chain_slots,
        ..ServerConfig::default()
    };
    let addr = ServerAddr::Tcp("127.0.0.1:0".parse::<SocketAddrV4>().unwrap());
    let mut server = match Server::with_config([addr], cfg, protocol) {
        Ok(s) => s,
        Err(e) if should_skip(&e) => return None,
        Err(e) => panic!("bind with fs pool: {e}"),
    };
    pers.set(server.register_self().expect("register_self")).unwrap();
    let ServerAddr::Tcp(v4) = server.local_addrs().remove(0) else {
        panic!("expected Tcp");
    };
    let stop = server.shutdown_handle();
    let client = thread::spawn(move || -> io::Result<Vec<u8>> {
        let _stop = ShutdownOnDrop(stop.clone()); // fail fast on panic
        let mut s = connect_tcp(v4)?;
        s.set_read_timeout(Some(Duration::from_secs(5)))?;
        send_framed(&mut s, b"chain")?;
        let reply = recv_framed(&mut s);
        drop(s);
        stop.shutdown();
        reply
    });
    server.serve_forever().expect("serve_forever");
    let reply = client.join().unwrap().expect("client io");
    Some(String::from_utf8_lossy(&reply).into_owned())
}

/// On a server with the chain slots, a chain reopens a file held `O_PATH` into its op's slot and sets, reads, syncs
/// and closes it there, and the mode it set is on the file. Without the slots the same chain is refused with a marked
/// `EINVAL` and the file keeps its mode.
#[test]
fn a_chain_sets_through_its_reopen_only_on_a_server_with_the_slots() {
    use std::os::unix::fs::PermissionsExt;
    let Some(ds) = dataset() else {
        return;
    };
    let fp = ds.join("ros-fs-chain.bin");
    let _ = std::fs::remove_file(&fp);
    std::fs::write(&fp, b"x").unwrap();
    std::fs::set_permissions(&fp, std::fs::Permissions::from_mode(0o644)).unwrap();
    let mode = || std::fs::metadata(&fp).unwrap().permissions().mode() & 0o7777;

    let Some(without) = serve_a_chain(&ds, c"ros-fs-chain.bin", false) else {
        return;
    };
    assert_eq!(
        without,
        "refused true mode None set Some(Err(Errno(EINVAL))) sync Some(Err(Errno(EINVAL))) close \
         Some(Err(Errno(EINVAL)))"
    );
    assert_eq!(mode(), 0o644);

    let Some(with) = serve_a_chain(&ds, c"ros-fs-chain.bin", true) else {
        return;
    };
    let _ = std::fs::remove_file(&fp);
    assert_eq!(
        with,
        "refused false mode Some(\"600\") set Some(Ok(0)) sync Some(Ok(0)) close Some(Ok(0))"
    );
}

/// On ZFS a chain through `/proc` sets the times of a symlink, a FIFO and a socket held `O_PATH`, which no reopen can
/// open, as their owner, and another user is refused `EPERM`, as `utimensat` refuses explicit times. The set of the
/// symlink sets the link and leaves its target as it was. Each set is of the times, since the kernel refuses a mode on
/// a symlink before it checks the caller (`notify_change` in `fs/attr.c`). Root-only, since the broker needs
/// `CAP_SETUID` to become the owner and the other, and a ZFS with no `system.truenas_setattr` skips unless
/// `TRUENAS_ROS_REQUIRE_ZFS_SETATTR` is set.
#[test]
fn a_chain_through_proc_sets_what_no_reopen_opens_as_the_owner_alone() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use truenas_ros::sync_fs::{SetTime, StatxTimestamp};
    use truenas_ros::uring_fs::{AsUser, CredBroker};
    const OWNER: u32 = 61_001;
    const OTHER: u32 = 61_002;
    if !root_or_skip("a_chain_through_proc_sets_what_no_reopen_opens_as_the_owner_alone") {
        return;
    }
    let Some(ds) = dataset() else {
        return;
    };
    let dir = ds.join(format!("ros-fs-chain-proc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
    std::fs::write(dir.join("target"), b"t").unwrap();
    std::os::unix::fs::symlink("target", dir.join("link")).unwrap();
    let fifo = std::ffi::CString::new(dir.join("fifo").into_os_string().into_encoded_bytes()).unwrap();
    // SAFETY: a NUL-terminated path, and `mkfifo` reads nothing else.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o644) }, 0);
    drop(std::os::unix::net::UnixListener::bind(dir.join("sock")).unwrap());
    for name in ["target", "link", "fifo", "sock"] {
        std::os::unix::fs::lchown(dir.join(name), Some(OWNER), Some(OWNER)).unwrap();
    }
    let anchor = Anchor::open(&dir).expect("anchor");

    let cell: Arc<OnceLock<[Personality; 3]>> = Arc::new(OnceLock::new());
    let pc = Arc::clone(&cell);
    let body = move |mut req: Request<'_, ()>| -> Response {
        let cmd = req.body.take();
        let (deferred, permit) = req.responder.defer();
        let Some(mut fs) = req.fs.take() else {
            return Response::Close;
        };
        let [root, owner, other] = *pc.get().expect("personalities set before serving");
        let (who, sec) = if cmd.starts_with(b"owner") {
            (owner, 1_000)
        } else {
            (other, 2_000)
        };
        let name = match &cmd[cmd.len() - 4..] {
            b"link" => c"link",
            b"fifo" => c"fifo",
            _ => c"sock",
        };
        let how = OpenHow::new().flags(OFlag::O_PATH | OFlag::O_NOFOLLOW);
        fs.open(root, &anchor, name, how, move |done, fs| {
            let Some(file) = done.file() else {
                return deferred.reply(echo_frame(format!("OPEN {:?}", done.result()).as_bytes()));
            };
            let at = SetTime::At(StatxTimestamp { sec, nsec: 0 });
            let chain = Chain {
                file,
                reopen: None,
                truncate: None,
                sets: [
                    Some((ZFS_SETATTR, ZfsSetattr::new().atime(at).mtime(at).to_bytes())),
                    None,
                    None,
                ],
                statx: None,
                sync: false,
                through_proc: true,
            };
            fs.chain(who, chain, move |done, _fs| {
                deferred.reply(echo_frame(format!("{:?}", done.step(ChainStep::Set(0))).as_bytes()));
            });
        });
        Response::Defer(permit)
    };
    let protocol = Protocol {
        accept: |_: Incoming<'_>| Some(()),
        header: length_prefix_header::<()>(PrefixWidth::U32, Endian::Big, false),
        body,
    };
    let cfg = ServerConfig {
        pool_size: 8,
        fs_ops: 16,
        fs_chain_slots: true,
        ..ServerConfig::default()
    };
    let addr = ServerAddr::Tcp("127.0.0.1:0".parse::<SocketAddrV4>().unwrap());
    // The ring must exist before the broker forks, since the broker inherits its fd, and the broker must fork before
    // any thread starts.
    let mut server = match Server::with_config([addr], cfg, protocol) {
        Ok(s) => s,
        Err(e) if should_skip(&e) => return,
        Err(e) => panic!("bind with fs pool: {e}"),
    };
    let root = server.register_self().expect("register_self");
    let broker = match CredBroker::spawn(&[&server]) {
        Ok(b) => b,
        Err(e) if should_skip(&e) => return,
        Err(e) => panic!("CredBroker::spawn: {e}"),
    };
    let creds = broker.handle(0).expect("broker handle");
    let owner = creds.register(&AsUser::new(OWNER, OWNER)).expect("register the owner");
    let other = creds.register(&AsUser::new(OTHER, OTHER)).expect("register the other");
    cell.set([root, owner, other]).unwrap();
    let ServerAddr::Tcp(v4) = server.local_addrs().remove(0) else {
        panic!("expected Tcp");
    };
    let stop = server.shutdown_handle();
    let client = thread::spawn(move || -> io::Result<Vec<String>> {
        let _stop = ShutdownOnDrop(stop.clone());
        let mut s = connect_tcp(v4)?;
        s.set_read_timeout(Some(Duration::from_secs(5)))?;
        let mut answers = Vec::new();
        for cmd in [
            "owner link",
            "owner fifo",
            "owner sock",
            "other link",
            "other fifo",
            "other sock",
        ] {
            send_framed(&mut s, cmd.as_bytes())?;
            answers.push(String::from_utf8_lossy(&recv_framed(&mut s)?).into_owned());
        }
        drop(s);
        stop.shutdown();
        Ok(answers)
    });
    server.serve_forever().expect("serve_forever");
    let answers = client.join().unwrap().expect("client io");
    let mtime = |name: &str| std::fs::symlink_metadata(dir.join(name)).unwrap().mtime();
    let times = ["link", "fifo", "sock", "target"].map(mtime);
    let _ = std::fs::remove_dir_all(&dir);
    if answers[0].contains("EOPNOTSUPP") {
        assert!(
            std::env::var_os("TRUENAS_ROS_REQUIRE_ZFS_SETATTR").is_none(),
            "TRUENAS_ROS_REQUIRE_ZFS_SETATTR is set but this ZFS has no handler for system.truenas_setattr"
        );
        return;
    }
    assert_eq!(answers[..3], ["Some(Ok(0))"; 3], "the owner sets each");
    assert_eq!(answers[3..], ["Some(Err(Errno(EPERM)))"; 3], "another is refused each");
    assert_eq!(times[..3], [1_000; 3], "the owner's times stay");
    assert_ne!(times[3], 1_000, "the link's target is not set");
}
