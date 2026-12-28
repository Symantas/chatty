// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! With a bus of its own and a logind that this test plays. (The system's real one is not asked.)

use super::*;
use crate::hardening::euid;
use crate::triggers::KeyHolder;
use std::io::BufRead;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use zbus::Variant;

/// A D-Bus daemon for this test alone.
struct Bus {
    daemon: Child,
    /// Where its socket is.
    path: String,
    _folder: tempfile::TempDir,
}

impl Bus {
    /// None: there is no such program here.
    fn start() -> Option<Bus> {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("bus").to_str().unwrap().to_owned();
        let mut daemon = Command::new("dbus-daemon");
        daemon.args(["--session", "--nofork", "--print-address=1", &format!("--address=unix:path={path}")]);
        let Ok(mut daemon) = daemon.stdout(Stdio::piped()).spawn() else {
            eprintln!("skipped: there is no dbus-daemon here");
            return None;
        };
        let mut ready = String::new();
        std::io::BufReader::new(daemon.stdout.take().unwrap()).read_line(&mut ready).unwrap();
        Some(Bus { daemon, path, _folder: folder })
    }
}

/// How a program connects there.
fn at(path: &str) -> connection::Builder<'static> {
    connection::Builder::address(&*format!("unix:path={path}"))
}

impl Drop for Bus {
    fn drop(&mut self) {
        let _ = self.daemon.kill();
        let _ = self.daemon.wait();
    }
}

const PATH: &str = "/org/freedesktop/login1/session/_31";
const ALICE: &str = "/org/freedesktop/login1/user/_1000";

#[derive(Default)]
struct Is {
    locked: bool,
    away: bool,
    /// The process is in no session, as in a terminal that the desktop started as a service.
    in_no_session: bool,
    /// The other end of the last inhibitor that it gave: it ends when that is let go.
    held: Option<std::os::unix::net::UnixStream>,
    given: usize,
}

struct FakeLogind {
    bus: Connection,
    is: Arc<Mutex<Is>>,
}

impl FakeLogind {
    fn start(address: &str) -> FakeLogind {
        let is = Arc::new(Mutex::new(Is::default()));
        let (address, state, (tells, bus)) = (address.to_owned(), is.clone(), channel());
        // (a connection works only for as long as the thread that made it waits for something of it)
        std::thread::spawn(move || {
            zbus::block_on(async {
                let bus = at(&address).name(LOGIND).build().await.unwrap();
                let mut asked = MessageStream::from(&bus);
                tells.send(bus.clone()).unwrap();
                while let Some(Ok(message)) = poll_fn(|cx| Pin::new(&mut asked).poll_next(cx)).await {
                    if message.message_type() == Type::MethodCall {
                        answer(&bus, &state, &message).await.unwrap();
                    }
                }
            })
        });
        let bus = bus.recv().unwrap();
        FakeLogind { bus, is }
    }

    fn says<B: serde::Serialize + zbus::zvariant::DynamicType>(&self, path: &str, interface: &str, what: &str, with: &B) {
        zbus::block_on(self.bus.emit_signal(None::<&str>, path, interface, what, with)).unwrap();
    }

    fn sleeps(&self, yes: bool) {
        self.says(MANAGER.0, MANAGER.1, "PrepareForSleep", &yes);
    }

    fn changes(&self, change: impl FnOnce(&mut Is)) {
        change(&mut self.is.lock().unwrap());
        let nothing = std::collections::HashMap::<&str, Variant<'_>>::new();
        self.says(PATH, PROPERTIES, "PropertiesChanged", &(SESSION, nothing, ["LockedHint", "Active"]));
    }

    /// Wait until the inhibitor is let go.
    fn may_sleep(&self) -> Duration {
        let mut held = self.is.lock().unwrap().held.take().expect("no inhibitor was asked for");
        held.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let since = Instant::now();
        assert_eq!(std::io::Read::read(&mut held, &mut [0]).expect("the inhibitor was never let go"), 0);
        since.elapsed()
    }

    fn is_held(&self) -> bool {
        self.is.lock().unwrap().held.is_some()
    }
}

async fn answer(bus: &Connection, is: &Mutex<Is>, message: &Message) -> zbus::Result<()> {
    let header = message.header();
    let member = header.member().unwrap().to_string();
    let path = |path: &str| OwnedObjectPath::try_from(path).unwrap();
    match member.as_str() {
        "GetSessionByPID" if is.lock().unwrap().in_no_session => {
            bus.reply_error(&header, "org.freedesktop.login1.NoSessionForPID", &"no session").await
        }
        "GetSessionByPID" => bus.reply(&header, &path(PATH)).await,
        "GetUserByPID" => bus.reply(&header, &path(ALICE)).await,
        "Inhibit" => {
            let (what, _, _, mode): (String, String, String, String) = message.body().deserialize()?;
            assert_eq!((&*what, &*mode), ("sleep", "delay"));
            let (ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
            {
                let mut is = is.lock().unwrap();
                (is.held, is.given) = (Some(ours), is.given + 1);
            }
            bus.reply(&header, &OwnedFd::from(std::os::fd::OwnedFd::from(theirs))).await
        }
        "Get" => {
            let (_, name): (String, String) = message.body().deserialize()?;
            let (locked, away) = {
                let is = is.lock().unwrap();
                (is.locked, is.away)
            };
            let value = match name.as_str() {
                "LockedHint" => Variant::from(locked),
                "Active" => Variant::from(!away),
                "Display" => Variant::from(("1".to_owned(), path(PATH).into_inner())),
                other => panic!("{other}"),
            };
            bus.reply(&header, &value).await
        }
        other => panic!("{other}"),
    }
}

/// The key holder, which takes `slow` to lock. What it was asked, and what it heard of who listens.
fn chat(address: &str, slow: Duration) -> (Receiver<Why>, Receiver<Watching>) {
    let (ours, theirs) = crate::parts::channel::pair().unwrap();
    let ((locks, locked), (tells, told)) = (channel(), channel());
    std::thread::spawn(move || {
        let lock = move |why| {
            std::thread::sleep(slow);
            locks.send(why).is_ok()
        };
        KeyHolder(theirs).answer(lock, move |now| drop(tells.send(now)));
    });
    let address = address.to_owned();
    std::thread::spawn(move || watch_at(&Asker::once_it_can_lock(ours).unwrap(), &address, euid()));
    (locked, told)
}

const SOON: Duration = Duration::from_secs(10);

/// Nothing (more) is asked.
fn quiet(locked: &Receiver<Why>) {
    assert_eq!(locked.recv_timeout(Duration::from_millis(300)).ok(), None);
}

#[test]
fn chatty_locks_before_the_computer_sleeps_and_when_you_lock_it_or_leave() {
    let Some(bus) = Bus::start() else { return };
    let logind = FakeLogind::start(&bus.path);
    let (locked, told) = chat(&bus.path, Duration::from_millis(300));
    assert_eq!(told.recv_timeout(SOON).unwrap(), Watching::All);
    quiet(&locked);
    assert!(logind.is_held(), "the computer would not wait");

    logind.sleeps(true);
    logind.may_sleep();
    assert_eq!(locked.try_recv().ok(), Some(Why::Sleep), "it may sleep before the chats are locked");
    logind.sleeps(false);
    let since = Instant::now();
    while !logind.is_held() {
        assert!(since.elapsed() < SOON, "the next time, it would not wait");
        std::thread::sleep(Duration::from_millis(10));
    }
    quiet(&locked);

    // Desktops that set only the hint, and those that wait for the signal.
    logind.changes(|is| is.locked = true);
    assert_eq!(locked.recv_timeout(SOON).unwrap(), Why::Desktop);
    logind.changes(|is| is.locked = false);
    quiet(&locked);
    logind.says(PATH, SESSION, "Lock", &());
    assert_eq!(locked.recv_timeout(SOON).unwrap(), Why::Desktop);
    logind.changes(|is| is.away = true);
    assert_eq!(locked.recv_timeout(SOON).unwrap(), Why::Switched);
    logind.changes(|is| is.away = false);

    // Another session, and another program that says the same as logind would.
    logind.says("/org/freedesktop/login1/session/_32", SESSION, "Lock", &());
    let stranger = zbus::block_on(at(&bus.path).build()).unwrap();
    let path = OwnedObjectPath::try_from(PATH).unwrap();
    zbus::block_on(stranger.emit_signal(None::<&str>, path, SESSION, "Lock", &())).unwrap();
    quiet(&locked);

    // logind starts anew, and the desktop was locked meanwhile.
    zbus::block_on(logind.bus.clone().close()).unwrap();
    assert!(matches!(told.recv_timeout(SOON).unwrap(), Watching::Failed(_)));
    drop(logind);
    let again = FakeLogind::start(&bus.path);
    again.is.lock().unwrap().locked = true;
    let since = Instant::now();
    while told.recv_timeout(SOON).unwrap() != Watching::All {
        assert!(since.elapsed() < SOON);
    }
    again.changes(|is| is.locked = true);
    assert_eq!(locked.recv_timeout(SOON).unwrap(), Why::Desktop);
    again.says(MANAGER.0, MANAGER.1, "SessionRemoved", &("1", OwnedObjectPath::try_from(PATH).unwrap()));
    assert_eq!(locked.recv_timeout(SOON).unwrap(), Why::Switched);
}

#[test]
fn a_chat_that_does_not_answer_does_not_keep_the_computer_awake() {
    let Some(bus) = Bus::start() else { return };
    let logind = FakeLogind::start(&bus.path);
    logind.is.lock().unwrap().in_no_session = true; // (then your desktop's counts)
    let (locked, told) = chat(&bus.path, Duration::from_secs(4));
    assert_eq!(told.recv_timeout(SOON).unwrap(), Watching::All);
    logind.sleeps(true);
    let waited = logind.may_sleep();
    assert!(waited > Duration::from_secs(2) && waited < Duration::from_millis(3900), "{waited:?}");
    // It locks once more as the computer wakes, as nobody knows whether it did.
    logind.sleeps(false);
    assert_eq!(locked.recv_timeout(SOON).unwrap(), Why::Sleep);
    assert_eq!(locked.recv_timeout(SOON).unwrap(), Why::Slept);
}

#[test]
fn a_computer_without_logind_says_so() {
    let not_here = |now: Watching, what: &str| match now {
        Watching::NotHere(why) => assert!(why.contains(what) && why.contains("still locks"), "{why}"),
        other => panic!("{other:?}"),
    };
    not_here(could_watch_at("/nonexistent/chatty-test", euid()), "no D-Bus");
    let Some(bus) = Bus::start() else { return };
    not_here(could_watch_at(&bus.path, euid()), "no logind");
    let (_locked, told) = chat(&bus.path, Duration::ZERO);
    not_here(told.recv_timeout(SOON).unwrap(), "no logind");

    let logind = FakeLogind::start(&bus.path);
    assert_eq!(could_watch_at(&bus.path, euid()), Watching::All);
    while told.recv_timeout(SOON).unwrap() != Watching::All {} // it is there now
    drop(logind);
}

#[test]
fn a_bus_that_hangs_up_is_no_missing_one() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("bus");
    let bus = std::os::unix::net::UnixListener::bind(&path).unwrap();
    std::thread::spawn(move || while bus.accept().is_ok() {});
    let now = could_watch_at(path.to_str().unwrap(), euid());
    assert!(matches!(now, Watching::Failed(_)), "{now:?}");
}

/// Any program of yours can offer a bus, but not as root.
#[test]
fn a_bus_that_is_not_the_systems_is_not_listened_to() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("bus");
    let bus = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let (tells, told) = channel();
    std::thread::spawn(move || tells.send(could_watch_at(path.to_str().unwrap(), euid() + 1)));
    let now = told.recv_timeout(SOON).expect("it waits for an answer from there");
    assert!(matches!(&now, Watching::Failed(why) if why.contains("another user")), "{now:?}");
    bus.set_nonblocking(true).unwrap();
    assert!(bus.accept().is_err(), "it was asked");
}
