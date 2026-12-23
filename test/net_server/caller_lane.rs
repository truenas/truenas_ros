use super::fs_chain::dataset;
use super::*;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::sync::OnceLock;
use truenas_ros::sync_fs::xattr::{XattrFlags, fsetxattr_proc};
use truenas_ros::sync_fs::{OFlag, OpenHow, SetTime, StatxTimestamp, ZFS_SETATTR, ZfsSetattr};
use truenas_ros::uring_fs::{Anchor, AsUser, Caps, CredBroker, Personality};

/// On ZFS a job of the caller lane sets the times of a symlink, a FIFO and a socket held `O_PATH`, which nothing can
/// open, as their owner, and another user is refused `EPERM`, as `utimensat` refuses explicit times. The set of the
/// symlink sets the link and leaves its target as it was. Each set is of the times, since the kernel refuses a mode on
/// a symlink before it checks the caller (`notify_change` in `fs/attr.c`). Root-only, since the lane needs `CAP_SETUID`
/// to become the owner and the other, and a ZFS with no `system.truenas_setattr` skips unless
/// `TRUENAS_ROS_REQUIRE_ZFS_SETATTR` is set.
#[test]
fn a_job_sets_what_nothing_opens_as_the_owner_alone() {
    const OWNER: u32 = 61_001;
    const OTHER: u32 = 61_002;
    if !root_or_skip("a_job_sets_what_nothing_opens_as_the_owner_alone") {
        return;
    }
    let Some(ds) = dataset() else {
        return;
    };
    let dir = ds.join(format!("ros-caller-lane-{}", std::process::id()));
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

    let cell: Arc<OnceLock<Personality>> = Arc::new(OnceLock::new());
    let pc = Arc::clone(&cell);
    let body = move |mut req: Request<'_, ()>| -> Response {
        let cmd = req.body.take();
        let (deferred, permit) = req.responder.defer();
        let Some(mut fs) = req.fs.take() else {
            return Response::Close;
        };
        let root = *pc.get().expect("personality set before serving");
        let (uid, sec) = if cmd.starts_with(b"owner") {
            (OWNER, 1_000)
        } else {
            (OTHER, 2_000)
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
            let times = ZfsSetattr::new().atime(at).mtime(at).to_bytes();
            fs.offload_as(
                AsUser::new(uid, uid),
                move || Ok(fsetxattr_proc(&file, ZFS_SETATTR, &times, XattrFlags::empty())?),
                move |set, _fs| deferred.reply(echo_frame(format!("{set:?}").as_bytes())),
            );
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
    cell.set(server.register_self().expect("register_self")).unwrap();
    let _broker = match CredBroker::spawn_keeping_setid(&[&server], Caps::empty(), Caps::empty()) {
        Ok(b) => b,
        Err(e) if should_skip(&e) => return,
        Err(e) => panic!("CredBroker::spawn_keeping_setid: {e}"),
    };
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
    assert_eq!(answers[..3], ["Ok(())"; 3], "the owner sets each");
    assert_eq!(answers[3..], ["Err(Errno(EPERM))"; 3], "another is refused each");
    assert_eq!(times[..3], [1_000; 3], "the owner's times stay");
    assert_ne!(times[3], 1_000, "the link's target is not set");
}
