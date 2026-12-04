// SPDX-License-Identifier: GPL-3.0-or-later

//! The device lease from the obsbot4linux daemon (protocol 2, `lease`, obsbot4linux 1.3).
//!
//! While the updater holds a lease on the camera's USB path, the daemon sends nothing to
//! whatever enumerates at that path. The lease lasts as long as the connection: it ends when
//! the process does, so there is no release code. Only the socket is touched here, never a
//! USB or V4L2 device.

use std::ffi::OsString;
use std::io::ErrorKind;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use obsbot_proto::client::{Client, ClientError};
use obsbot_proto::{ErrorCode, Hello, SOCKET_ENV, SOCKET_NAME};

use crate::error::{Error, Result};

/// The `client` string of our `hello`; the daemon names the lease holder with it.
pub const CLIENT_NAME: &str = concat!("obsbot4linux-updater ", env!("CARGO_PKG_VERSION"));

/// What to do about a daemon that cannot lease.
const OLD_DAEMON_HINT: &str =
    "update obsbot4linux to 1.3.0, or stop obsbot4linux.socket and obsbot4linux.service";

/// The daemon's socket, from the process environment. See [`socket_path_from`].
pub fn socket_path() -> Option<PathBuf> {
    socket_path_from(
        std::env::var_os(SOCKET_ENV),
        std::env::var_os("XDG_RUNTIME_DIR"),
        std::env::var_os("SUDO_UID"),
        nix::unistd::geteuid().is_root(),
    )
}

/// The daemon's socket: `$OBSBOT4LINUX_SOCKET` if set; else, when running as root under
/// `sudo`, the invoking user's runtime directory `/run/user/$SUDO_UID` (ahead of
/// `$XDG_RUNTIME_DIR`, which `sudo -i` may set to root's own `/run/user/0`); else
/// `$XDG_RUNTIME_DIR/obsbot4linux.sock`; else `/run/user/$SUDO_UID`. `None` when none of these
/// can be found.
fn socket_path_from(
    socket_env: Option<OsString>,
    xdg_runtime_dir: Option<OsString>,
    sudo_uid: Option<OsString>,
    euid_is_root: bool,
) -> Option<PathBuf> {
    if let Some(path) = socket_env.filter(|p| !p.is_empty()) {
        return Some(PathBuf::from(path));
    }
    let sudo = sudo_socket(sudo_uid);
    if euid_is_root && sudo.is_some() {
        return sudo;
    }
    xdg_runtime_dir
        .filter(|d| !d.is_empty())
        .map(|dir| PathBuf::from(dir).join(SOCKET_NAME))
        .or(sudo)
}

/// `/run/user/<uid>/obsbot4linux.sock` for a numeric `SUDO_UID`.
fn sudo_socket(sudo_uid: Option<OsString>) -> Option<PathBuf> {
    let uid = sudo_uid?.into_string().ok()?;
    if uid.is_empty() || !uid.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(Path::new("/run/user").join(uid).join(SOCKET_NAME))
}

/// A lease the daemon has granted. Dropping it closes the connection and ends the lease.
pub struct Lease {
    client: Client,
    socket: PathBuf,
    path: String,
}

/// The result of asking for a lease when nothing forbids going on.
pub enum Outcome {
    /// The daemon granted the lease.
    Held(Box<Lease>),
    /// No daemon could be reached; the line says why. The flash goes on without a lease.
    NoDaemon(String),
}

/// Asks the daemon at `socket` for a lease on the USB path `path` (`"3-2.1"`). An `Err` is a
/// refusal: the flash must not start.
pub fn acquire(socket: Option<&Path>, path: &str) -> Result<Outcome> {
    let Some(socket) = socket else {
        return Ok(Outcome::NoDaemon(
            "could not locate an obsbot4linux daemon (none of OBSBOT4LINUX_SOCKET, \
             XDG_RUNTIME_DIR or SUDO_UID is set), going on without a lease"
                .into(),
        ));
    };
    let client = match Client::connect_to(socket, Hello::new(CLIENT_NAME)) {
        Ok(client) => client,
        Err(ClientError::Connect { source, .. })
            if matches!(
                source.kind(),
                ErrorKind::NotFound | ErrorKind::ConnectionRefused
            ) =>
        {
            return Ok(Outcome::NoDaemon(format!(
                "no obsbot4linux daemon listening at {}, no lease needed",
                socket.display()
            )));
        }
        Err(ClientError::Connect { source, .. }) => {
            return Err(Error::Lease(format!(
                "cannot connect to the obsbot4linux daemon at {}: {source}",
                socket.display()
            )));
        }
        Err(e @ (ClientError::OldDaemon | ClientError::Protocol { .. })) => {
            return Err(Error::Lease(format!("{e}; {OLD_DAEMON_HINT}")));
        }
        Err(e) => {
            return Err(Error::Lease(format!(
                "the obsbot4linux daemon at {} did not answer hello ({e}); {OLD_DAEMON_HINT}",
                socket.display()
            )));
        }
    };
    let version = &client.hello().daemon;
    if !at_least_1_3(version) {
        return Err(Error::Lease(format!(
            "the obsbot4linux daemon is version {version}, which cannot lease a device; \
             {OLD_DAEMON_HINT}"
        )));
    }
    let mut lease = Lease {
        client,
        socket: socket.to_path_buf(),
        path: path.to_owned(),
    };
    lease.take()?;
    Ok(Outcome::Held(Box::new(lease)))
}

/// Right before the trigger when no lease was taken because no daemon answered: if one
/// answers at `socket` now, it may read the camera during the flash, so stop. Nothing has been
/// sent yet. Only connects; sends nothing.
pub fn check_still_no_daemon(socket: Option<&Path>) -> Result<()> {
    if let Some(socket) = socket
        && UnixStream::connect(socket).is_ok()
    {
        return Err(Error::Stopped(format!(
            "an obsbot4linux daemon now answers at {}; nothing was sent to the camera, run \
             the updater again to take a lease",
            socket.display()
        )));
    }
    Ok(())
}

impl Lease {
    /// The leased USB path.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The `lease` request on the current connection.
    fn take(&mut self) -> Result<()> {
        match self.client.lease(&self.path) {
            Ok(()) => Ok(()),
            Err(ClientError::Refused(body)) if body.code == ErrorCode::Busy => Err(Error::Lease(
                format!("the camera is in use by another program: {}", body.message),
            )),
            Err(e) => Err(Error::Lease(format!(
                "the obsbot4linux daemon did not grant the lease on {}: {e}",
                self.path
            ))),
        }
    }

    /// Whether the daemon has ended the connection, and with it the lease. Does not wait.
    pub fn lost(&mut self) -> bool {
        self.client.closed()
    }

    /// Right before the trigger: a lost lease stops the flash. Nothing has been sent yet.
    pub fn check_before_trigger(&mut self) -> Result<()> {
        if self.lost() {
            return Err(Error::Stopped(format!(
                "the lease on {} was lost (did the obsbot4linux daemon restart?); nothing was \
                 sent to the camera",
                self.path
            )));
        }
        Ok(())
    }

    /// Right before the status read after the camera returned as a webcam at `webcam_path`.
    /// The webcam must be back at the leased path, and a lost lease is taken again, once.
    /// `Err` is the reason to skip the status read.
    pub fn check_before_status(
        &mut self,
        webcam_path: Option<&str>,
    ) -> std::result::Result<(), String> {
        if webcam_path != Some(self.path.as_str()) {
            return Err(format!(
                "the camera came back at USB path {}, not at the leased {}",
                webcam_path.unwrap_or("(unknown)"),
                self.path
            ));
        }
        if !self.lost() {
            return Ok(());
        }
        self.retake().map_err(|e| {
            format!(
                "the lease on {} was lost and could not be taken again: {e}",
                self.path
            )
        })
    }

    /// A new connection and the same lease on it.
    fn retake(&mut self) -> Result<()> {
        match acquire(Some(&self.socket), &self.path)? {
            Outcome::Held(lease) => {
                *self = *lease;
                Ok(())
            }
            Outcome::NoDaemon(why) => Err(Error::Lease(why)),
        }
    }
}

/// Whether a daemon version is 1.3.0 or newer. A pre-release of 1.3.0 counts as 1.3.0: the
/// lease came with its first release candidate. An unreadable version is not.
fn at_least_1_3(version: &str) -> bool {
    let core = version.split(['-', '+']).next().unwrap_or("");
    let mut parts = core.split('.').map(|p| p.parse::<u64>());
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(Ok(major)), Some(Ok(minor)), Some(Ok(_patch)), None) => (major, minor) >= (1, 3),
        _ => false,
    }
}

/// The USB path (`"3-2.1"`) of the V4L2 node `node` (`/dev/video2` or a link to it), looked up
/// under `class_dir` (normally `/sys/class/video4linux`): the parent of the node's interface.
/// Only reads links; opens nothing.
pub fn usb_path_of_video(node: &Path, class_dir: &Path) -> Option<String> {
    let name = std::fs::canonicalize(node).ok()?.file_name()?.to_owned();
    let usb = std::fs::canonicalize(class_dir.join(name).join("device").join("..")).ok()?;
    let path = usb.file_name()?.to_str()?.to_owned();
    obsbot_proto::is_usb_path(&path).then_some(path)
}

/// The USB path of the camera in webcam mode, if there is one.
pub fn webcam_usb_path() -> Option<String> {
    usb_path_of_video(
        &crate::trigger::webcam_node()?,
        Path::new("/sys/class/video4linux"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::mpsc;
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    const PATH: &str = "3-2.1";

    /// A fresh, empty directory for one test's socket (never the real runtime directory),
    /// removed when dropped.
    struct TempDir(PathBuf);

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn temp_dir() -> TempDir {
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "o4l-upd-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }

    fn hello_ok(daemon: &str, protocol: u32) -> String {
        format!(
            r#"{{"id":1,"ok":{{"protocol":{protocol},"daemon":"{daemon}","devices":[],"states":{{}}}}}}"#
        )
    }

    const LEASE_OK: &str = r#"{"id":2,"ok":{}}"#;
    const LEASE_BUSY: &str = r#"{"id":2,"error":{"code":"busy","message":"3-2.1 is leased by obsbot4linux 1.3.0 test"}}"#;

    /// One connection of the fake daemon: a reply per request line, then how it ends.
    struct Conn {
        replies: Vec<String>,
        /// Close right after the last reply (and report it); otherwise hold the connection
        /// until the client closes it.
        close: bool,
    }

    /// The fake daemon: a Unix socket in a temp dir that serves `conns` one after another.
    /// The handle yields every request line received; `closed` gets one message per
    /// connection the fake closed itself.
    struct Fake {
        socket: PathBuf,
        handle: JoinHandle<Vec<String>>,
        closed: mpsc::Receiver<()>,
        _dir: TempDir,
    }

    fn fake(conns: Vec<Conn>) -> Fake {
        let dir = temp_dir();
        let socket = dir.0.join("obsbot4linux.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let (tx, closed) = mpsc::channel();
        let handle = thread::spawn(move || {
            let mut seen = Vec::new();
            for conn in conns {
                let (stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(10)))
                    .unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut writer = stream;
                for reply in &conn.replies {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    seen.push(line.trim_end().to_owned());
                    writer.write_all(format!("{reply}\n").as_bytes()).unwrap();
                }
                if conn.close {
                    drop(reader);
                    drop(writer);
                    let _ = tx.send(());
                } else {
                    // Hold until the client goes away; record anything else it sends.
                    let mut line = String::new();
                    while reader.read_line(&mut line).unwrap_or(0) > 0 {
                        seen.push(line.trim_end().to_owned());
                        line.clear();
                    }
                }
            }
            seen
        });
        Fake {
            socket,
            handle,
            closed,
            _dir: dir,
        }
    }

    fn wait_closed(f: &Fake) {
        f.closed
            .recv_timeout(Duration::from_secs(10))
            .expect("the fake closed the connection");
    }

    fn held(outcome: Result<Outcome>) -> Lease {
        match outcome {
            Ok(Outcome::Held(lease)) => *lease,
            Ok(Outcome::NoDaemon(why)) => panic!("no daemon: {why}"),
            Err(e) => panic!("refused: {e}"),
        }
    }

    fn refusal(outcome: Result<Outcome>) -> String {
        match outcome {
            Err(Error::Lease(m)) => m,
            Err(e) => panic!("another error: {e}"),
            Ok(_) => panic!("not refused"),
        }
    }

    /// The flash may only start once the daemon has let go of the camera: the lease is asked
    /// for on our own non-subscribing connection, under our name, for the camera's path.
    #[test]
    fn a_granted_lease_is_held_on_the_path() {
        let f = fake(vec![Conn {
            replies: vec![hello_ok("1.3.0", 2), LEASE_OK.into()],
            close: false,
        }]);
        let mut lease = held(acquire(Some(&f.socket), PATH));
        assert_eq!(lease.path(), PATH);
        assert!(!lease.lost());
        assert!(lease.check_before_trigger().is_ok());
        drop(lease);
        let seen = f.handle.join().unwrap();
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert!(seen[0].contains(r#""subscribe":false"#), "{}", seen[0]);
        assert!(seen[0].contains(CLIENT_NAME), "{}", seen[0]);
        assert!(
            seen[1].contains(r#""lease":{"path":"3-2.1"}"#),
            "{}",
            seen[1]
        );
    }

    /// The release candidate is the first version with the lease; the live acceptance runs
    /// on it.
    #[test]
    fn a_release_candidate_of_1_3_0_can_lease() {
        let f = fake(vec![Conn {
            replies: vec![hello_ok("1.3.0-rc.1", 2), LEASE_OK.into()],
            close: false,
        }]);
        held(acquire(Some(&f.socket), PATH));
    }

    /// Another program holds the camera: flashing now would fight it, so refuse and say who.
    #[test]
    fn a_busy_path_is_refused_naming_the_holder() {
        let f = fake(vec![Conn {
            replies: vec![hello_ok("1.3.0", 2), LEASE_BUSY.into()],
            close: false,
        }]);
        let m = refusal(acquire(Some(&f.socket), PATH));
        assert!(m.contains("leased by obsbot4linux 1.3.0 test"), "{m}");
    }

    /// A 1.2 daemon cannot keep away from the camera; the user must update it or stop it.
    /// Nothing is asked of it after hello.
    #[test]
    fn a_daemon_older_than_1_3_is_refused_with_the_hint() {
        let f = fake(vec![Conn {
            replies: vec![hello_ok("1.2.0", 2)],
            close: false,
        }]);
        let m = refusal(acquire(Some(&f.socket), PATH));
        assert!(m.contains("1.2.0"), "{m}");
        assert!(m.contains(OLD_DAEMON_HINT), "{m}");
        assert_eq!(f.handle.join().unwrap().len(), 1, "only hello was sent");
    }

    /// A daemon of another protocol cannot be asked for a lease either.
    #[test]
    fn a_daemon_that_is_not_protocol_2_is_refused_with_the_hint() {
        let f = fake(vec![Conn {
            replies: vec![hello_ok("2.0.0", 3)],
            close: false,
        }]);
        let m = refusal(acquire(Some(&f.socket), PATH));
        assert!(m.contains(OLD_DAEMON_HINT), "{m}");
    }

    /// No socket file: no daemon runs, so nothing can touch the camera; go on.
    #[test]
    fn no_socket_file_goes_on_without_a_lease() {
        let dir = temp_dir();
        let socket = dir.0.join("obsbot4linux.sock");
        assert!(matches!(
            acquire(Some(&socket), PATH),
            Ok(Outcome::NoDaemon(m)) if m.contains("no obsbot4linux daemon listening")
        ));
    }

    /// A socket file nobody listens on (a stopped daemon) is the same as no daemon.
    #[test]
    fn a_refused_connection_goes_on_without_a_lease() {
        let dir = temp_dir();
        let socket = dir.0.join("obsbot4linux.sock");
        drop(UnixListener::bind(&socket).unwrap());
        assert!(socket.exists());
        assert!(matches!(
            acquire(Some(&socket), PATH),
            Ok(Outcome::NoDaemon(m)) if m.contains("no obsbot4linux daemon listening")
        ));
    }

    /// A socket we may not connect to hides a daemon that may hold the camera: refuse, and
    /// say why rather than blaming hello.
    #[test]
    fn a_socket_without_permission_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        if nix::unistd::geteuid().is_root() {
            return; // root ignores the file mode
        }
        let dir = temp_dir();
        let socket = dir.0.join("obsbot4linux.sock");
        let _listener = UnixListener::bind(&socket).unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o000)).unwrap();
        let m = refusal(acquire(Some(&socket), PATH));
        assert!(m.contains("cannot connect"), "{m}");
    }

    /// A daemon that appeared after "no daemon" (socket activation, a login) could read the
    /// camera during the flash: stop before the trigger.
    #[test]
    fn a_daemon_that_appears_before_the_trigger_stops() {
        let dir = temp_dir();
        let socket = dir.0.join("obsbot4linux.sock");
        assert!(check_still_no_daemon(None).is_ok());
        assert!(check_still_no_daemon(Some(&socket)).is_ok());
        let _listener = UnixListener::bind(&socket).unwrap();
        assert!(matches!(
            check_still_no_daemon(Some(&socket)),
            Err(Error::Stopped(m)) if m.contains("now answers")
        ));
    }

    /// The updater must work standalone: without any way to find a socket it goes on.
    #[test]
    fn no_socket_path_goes_on_without_a_lease() {
        assert!(matches!(
            acquire(None, PATH),
            Ok(Outcome::NoDaemon(m)) if m.contains("could not locate")
        ));
    }

    /// `sudo -i` on Debian/Ubuntu sets XDG_RUNTIME_DIR to root's /run/user/0, where no
    /// daemon runs; the user's daemon holding the camera must still be found.
    #[test]
    fn as_root_under_sudo_the_invoking_user_beats_xdg_runtime_dir() {
        let at = |dir: &str| Some(PathBuf::from(dir).join(SOCKET_NAME));
        assert_eq!(
            socket_path_from(None, Some("/run/user/0".into()), Some("1000".into()), true),
            at("/run/user/1000")
        );
        // OBSBOT4LINUX_SOCKET still wins.
        assert_eq!(
            socket_path_from(Some("/x/s".into()), None, Some("1000".into()), true),
            Some(PathBuf::from("/x/s"))
        );
        // Not root: XDG_RUNTIME_DIR is the user's own; SUDO_UID only as the last resort.
        assert_eq!(
            socket_path_from(
                None,
                Some("/run/user/1001".into()),
                Some("1000".into()),
                false
            ),
            at("/run/user/1001")
        );
        assert_eq!(
            socket_path_from(None, None, Some("1000".into()), false),
            at("/run/user/1000")
        );
        assert_eq!(
            socket_path_from(None, Some("/run/user/0".into()), None, true),
            at("/run/user/0")
        );
        assert_eq!(
            socket_path_from(Some("".into()), Some("".into()), None, true),
            None
        );
    }

    /// Under sudo the invoking user's daemon is found in that user's runtime directory.
    #[test]
    fn sudo_uses_the_invoking_users_runtime_dir() {
        assert_eq!(
            sudo_socket(Some("1000".into())),
            Some(PathBuf::from("/run/user/1000/obsbot4linux.sock"))
        );
        assert_eq!(sudo_socket(None), None);
        assert_eq!(sudo_socket(Some("".into())), None);
        assert_eq!(sudo_socket(Some("../0".into())), None);
    }

    /// A lease lost before the trigger means the daemon may be reading the camera again:
    /// stop while nothing has been sent.
    #[test]
    fn a_lease_lost_before_the_trigger_stops() {
        let f = fake(vec![Conn {
            replies: vec![hello_ok("1.3.0", 2), LEASE_OK.into()],
            close: true,
        }]);
        let mut lease = held(acquire(Some(&f.socket), PATH));
        wait_closed(&f);
        assert!(lease.lost());
        assert!(matches!(
            lease.check_before_trigger(),
            Err(Error::Stopped(_))
        ));
    }

    /// After a daemon restart the lease is taken again, once, before the status read.
    #[test]
    fn a_lease_lost_before_the_status_read_is_taken_again() {
        let f = fake(vec![
            Conn {
                replies: vec![hello_ok("1.3.0", 2), LEASE_OK.into()],
                close: true,
            },
            Conn {
                replies: vec![hello_ok("1.3.0", 2), LEASE_OK.into()],
                close: false,
            },
        ]);
        let mut lease = held(acquire(Some(&f.socket), PATH));
        wait_closed(&f);
        assert_eq!(lease.check_before_status(Some(PATH)), Ok(()));
        assert!(!lease.lost());
        drop(lease);
        let seen = f.handle.join().unwrap();
        assert_eq!(
            seen.len(),
            4,
            "two connections, each hello and lease: {seen:?}"
        );
        assert!(
            seen[3].contains(r#""lease":{"path":"3-2.1"}"#),
            "{}",
            seen[3]
        );
    }

    /// If the new lease cannot be had, the status read is skipped, not done unprotected.
    #[test]
    fn a_lease_that_cannot_be_taken_again_skips_the_status_read() {
        let f = fake(vec![
            Conn {
                replies: vec![hello_ok("1.3.0", 2), LEASE_OK.into()],
                close: true,
            },
            Conn {
                replies: vec![hello_ok("1.3.0", 2), LEASE_BUSY.into()],
                close: false,
            },
        ]);
        let mut lease = held(acquire(Some(&f.socket), PATH));
        wait_closed(&f);
        let why = lease.check_before_status(Some(PATH)).unwrap_err();
        assert!(why.contains("could not be taken again"), "{why}");
        assert!(why.contains("leased by obsbot4linux 1.3.0 test"), "{why}");
    }

    /// A camera back at another path is not covered by the lease: skip the status read.
    #[test]
    fn a_webcam_at_another_path_skips_the_status_read() {
        let f = fake(vec![Conn {
            replies: vec![hello_ok("1.3.0", 2), LEASE_OK.into()],
            close: false,
        }]);
        let mut lease = held(acquire(Some(&f.socket), PATH));
        let why = lease.check_before_status(Some("3-2.4")).unwrap_err();
        assert!(why.contains("3-2.4") && why.contains(PATH), "{why}");
        assert!(lease.check_before_status(None).is_err());
        assert_eq!(lease.check_before_status(Some(PATH)), Ok(()));
    }

    #[test]
    fn versions_from_1_3_0_on_can_lease() {
        for v in ["1.3.0", "1.3.0-rc.1", "1.3.7", "1.10.0", "2.0.0"] {
            assert!(at_least_1_3(v), "{v}");
        }
        for v in ["1.2.9", "1.2.0", "0.13.0", "1.3", "", "x.y.z", "1.3.0.1"] {
            assert!(!at_least_1_3(v), "{v}");
        }
    }

    /// The leased path is the USB device the webcam's interface belongs to, as in sysfs.
    #[test]
    fn the_webcam_usb_path_is_the_parent_of_its_interface() {
        let dir = temp_dir();
        let root = &dir.0;
        let iface = root.join("devices/pci0000:00/usb3/3-2/3-2.1/3-2.1:1.0");
        std::fs::create_dir_all(&iface).unwrap();
        let class = root.join("class");
        std::fs::create_dir_all(class.join("video2")).unwrap();
        std::os::unix::fs::symlink(&iface, class.join("video2/device")).unwrap();
        let dev = root.join("dev");
        std::fs::create_dir_all(&dev).unwrap();
        std::fs::write(dev.join("video2"), b"").unwrap();
        let by_id = dev.join("usb-Remo_Tech_OBSBOT-video-index0");
        std::os::unix::fs::symlink(dev.join("video2"), &by_id).unwrap();
        assert_eq!(usb_path_of_video(&by_id, &class).as_deref(), Some(PATH));
        assert_eq!(usb_path_of_video(&dev.join("video9"), &class), None);
    }
}
