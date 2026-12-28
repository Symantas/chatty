// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What locks Chatty when you did not: the computer goes to sleep, you lock your desktop, or another user comes to
//! the front. (The idle lock is the window's own, see [`crate::app`].)
//!
//! Only the launcher can ask the system about these. It says so to the key holder ([`LockAsks`]), which locks and
//! answers, and a computer that is about to sleep waits for that answer, though not for long. The key holder looks at
//! its clocks besides: a computer that slept locks Chatty as it wakes, also where nobody said so before.

use std::fmt;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime};

#[cfg(target_os = "linux")]
pub(crate) mod linux;
#[cfg(windows)]
pub(crate) mod windows;

#[cfg(any(target_os = "linux", windows))]
pub use between::{Asker, KeyHolder};
/// What the system says, for the launcher.
#[cfg(target_os = "linux")]
pub(crate) use linux as system;
#[cfg(windows)]
pub(crate) use windows as system;

/// Why Chatty locks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// The computer is about to sleep.
    Sleep,
    /// The desktop is locked.
    Desktop,
    /// Another user is in front, or this session has ended.
    Switched,
    /// The computer has slept, says the clock.
    Slept,
}

impl Why {
    pub const ALL: [Why; 4] = [Why::Sleep, Why::Desktop, Why::Switched, Why::Slept];
}

/// For the window that asks for your passphrase.
impl fmt::Display for Why {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Why::Sleep => "The computer went to sleep.",
            Why::Desktop => "The desktop was locked.",
            Why::Switched => "This desktop was not in front any more.",
            Why::Slept => "The computer slept.",
        })
    }
}

/// Whether Chatty hears of all these.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Watching {
    All,
    /// Nobody on this computer could tell: why.
    NotHere(String),
    /// Something that should tell does not: why.
    Failed(String),
}

/// What a session looks like to its system.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Session {
    pub locked: bool,
    pub in_front: bool,
}

/// The session as it was seen last.
#[derive(Default)]
pub struct Seen(Option<Session>);

impl Seen {
    /// What `now` is a reason for. Only a change is one: whoever starts Chatty in a session that isn't in front, as over
    /// SSH, uses it that way.
    pub fn look(&mut self, now: Session) -> Option<Why> {
        let before = self.0.replace(now)?;
        if now.locked && !before.locked {
            Some(Why::Desktop)
        } else if !now.in_front && before.in_front {
            Some(Why::Switched)
        } else {
            None
        }
    }
}

/// What the clocks say at one moment.
#[derive(Clone, Copy, Debug)]
pub struct Clocks {
    /// How long the computer has slept since it started, where the system counts that.
    pub asleep: Option<Duration>,
    /// Goes on only while the computer runs, on most systems.
    pub running: Instant,
    pub wall: SystemTime,
}

/// So much sleep counts,
const NAP: Duration = Duration::from_secs(1);
/// and such a jump of the time of day, which is also set right now and then.
const JUMP: Duration = Duration::from_secs(10);
/// How often the clocks are looked at.
const LOOK: Duration = Duration::from_secs(1);

impl Clocks {
    pub fn now() -> Clocks {
        Clocks { asleep: asleep(), running: Instant::now(), wall: SystemTime::now() }
    }

    /// Whether the computer slept between `self` and `later`.
    pub fn slept_until(&self, later: &Clocks) -> bool {
        let counted = self.asleep.zip(later.asleep).is_some_and(|(before, now)| now.saturating_sub(before) >= NAP);
        let ran = later.running.saturating_duration_since(self.running);
        let jumped = later.wall.duration_since(self.wall).is_ok_and(|passed| passed.saturating_sub(ran) >= JUMP);
        counted || jumped
    }
}

#[cfg(target_os = "linux")]
fn asleep() -> Option<Duration> {
    // (this one first: a pause between the two then counts as less sleep, never as more)
    let all = clock(libc::CLOCK_BOOTTIME)?;
    all.checked_sub(clock(libc::CLOCK_MONOTONIC)?).or(Some(Duration::ZERO))
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn clock(which: libc::clockid_t) -> Option<Duration> {
    let mut time = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: writes one timespec, which `time` is.
    let read = unsafe { libc::clock_gettime(which, &mut time) } == 0;
    read.then(|| Duration::new(time.tv_sec.unsigned_abs(), time.tv_nsec as u32))
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn asleep() -> Option<Duration> {
    use windows_sys::Win32::System::SystemInformation::GetTickCount64;
    use windows_sys::Win32::System::WindowsProgramming::QueryUnbiasedInterruptTime;
    let mut awake = 0u64; // in steps of 100 nanoseconds
                          // SAFETY: the first takes nothing, and the second writes one number, which `awake` is.
    let (all, read) = unsafe { (GetTickCount64(), QueryUnbiasedInterruptTime(&mut awake)) };
    (read != 0).then(|| Duration::from_millis(all).saturating_sub(Duration::from_micros(awake / 10)))
}

#[cfg(not(any(target_os = "linux", windows)))]
fn asleep() -> Option<Duration> {
    None
}

/// What Chatty hears of here, once its window is there.
static WATCHING: (Mutex<Option<Watching>>, Condvar) = (Mutex::new(None), Condvar::new());
/// The launcher may take so long to say it.
const SAID_WITHIN: Duration = Duration::from_secs(3);

const ONE_PROCESS: &str = "this Chatty is one process, which only sees by the clock that the computer slept";

/// Whether this chat hears of all.
pub fn watching() -> Watching {
    let watching = WATCHING.0.lock().unwrap_or_else(|e| e.into_inner());
    let waited = WATCHING.1.wait_timeout_while(watching, SAID_WITHIN, |watching| watching.is_none());
    let (watching, _) = waited.unwrap_or_else(|e| e.into_inner());
    watching.clone().unwrap_or_else(|| Watching::Failed("the part of Chatty that listens has not said whether it can".into()))
}

fn watching_is(now: Watching) {
    *WATCHING.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(now);
    WATCHING.1.notify_all();
}

/// Whether a chat on this computer could hear of all.
pub fn could_watch() -> Watching {
    #[cfg(any(target_os = "linux", windows))]
    {
        // (whoever it asks may not answer)
        let (tell, told) = std::sync::mpsc::sync_channel(1);
        let asks = move || drop(tell.send(system::could_watch()));
        let asked = std::thread::Builder::new().name("chatty-asks".into()).spawn(asks);
        let answer = asked.ok().and_then(|_| told.recv_timeout(SAID_WITHIN).ok());
        answer.unwrap_or_else(|| Watching::Failed("the system does not answer".into()))
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    Watching::NotHere(ONE_PROCESS.into())
}

type Lock = dyn Fn(Why) -> bool + Send + Sync;

/// For as long as this is there, Chatty locks for each [`Why`].
pub struct Locks {
    _lock: Arc<Lock>,
}

/// From now on, `lock` is called for each [`Why`], in a thread that may wait. It says whether the chats are hidden now.
pub fn lock_with(lock: impl Fn(Why) -> bool + Send + Sync + 'static) -> Result<Locks, String> {
    let lock: Arc<Lock> = Arc::new(lock);
    let thread = |name: &str| std::thread::Builder::new().name(name.into());
    let for_clock = Arc::downgrade(&lock);
    let clock = move || {
        let mut before = Clocks::now();
        loop {
            std::thread::sleep(LOOK);
            let now = Clocks::now();
            let Some(lock) = for_clock.upgrade() else { return };
            if before.slept_until(&now) {
                lock(Why::Slept);
            }
            before = now;
        }
    };
    thread("chatty-clock").spawn(clock).map_err(|e| e.to_string())?;
    #[cfg(any(target_os = "linux", windows))]
    if let Some(launcher) = crate::parts::take_locks() {
        let asked = Arc::downgrade(&lock);
        let answers = move || KeyHolder(launcher).answer(|why| asked.upgrade().is_some_and(|lock| lock(why)), watching_is);
        thread("chatty-locks").spawn(answers).map_err(|e| e.to_string())?;
        return Ok(Locks { _lock: lock });
    }
    watching_is(Watching::NotHere(ONE_PROCESS.into()));
    Ok(Locks { _lock: lock })
}

/// The link on which the launcher asks and the key holder locks.
#[cfg(any(target_os = "linux", windows))]
mod between {
    use super::{Watching, Why};
    use crate::parts::channel::Channel;
    use crate::parts::wire::{LockAsks, LockSays};
    use std::io;
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    /// The key holder's end.
    pub struct KeyHolder(pub(crate) Channel);

    impl KeyHolder {
        /// Say that there is something to lock, and lock whenever the launcher says why, until it is gone.
        pub fn answer(self, lock: impl Fn(Why) -> bool, watching: impl Fn(Watching)) {
            let mut sent = self.0.send(&LockSays::CanLock, None);
            while sent.is_ok() {
                sent = match self.0.receive() {
                    Ok(Some((LockAsks::Lock { id, why }, _))) => self.0.send(&LockSays::Locked { id, hidden: lock(why) }, None),
                    Ok(Some((LockAsks::Watching(now), _))) => {
                        watching(now);
                        Ok(())
                    }
                    Ok(None) | Err(_) => break,
                };
            }
            watching(Watching::Failed("the part of Chatty that listens has ended".into()));
        }
    }

    /// The launcher's end.
    pub struct Asker(Mutex<(Channel, u32)>);

    impl Asker {
        /// Wait until there is something to lock. None: there never will be.
        pub fn once_it_can_lock(link: Channel) -> Option<Asker> {
            match link.receive() {
                Ok(Some((LockSays::CanLock, _))) => Some(Asker(Mutex::new((link, 0)))),
                _ => None,
            }
        }

        /// Have it lock, and wait for that, but not longer than `within`. Whether the chats are hidden now.
        pub fn lock(&self, why: Why, within: Duration) -> bool {
            let until = Instant::now() + within;
            let mut link = self.0.lock().unwrap_or_else(|e| e.into_inner());
            link.1 = link.1.wrapping_add(1);
            let (link, id) = (&link.0, link.1);
            let answer = || -> io::Result<bool> {
                link.wait_at_most(left(until))?;
                link.send(&LockAsks::Lock { id, why }, None)?;
                loop {
                    link.wait_at_most(left(until))?;
                    match link.receive()? {
                        Some((LockSays::Locked { id: of, hidden }, _)) if of == id => return Ok(hidden),
                        // (the answer to one that nobody waited for any more)
                        Some((LockSays::Locked { .. }, _)) => {}
                        _ => return Ok(false),
                    }
                }
            };
            answer().unwrap_or(false)
        }

        /// Say what is heard of from now on.
        pub fn watching(&self, now: Watching) {
            let link = self.0.lock().unwrap_or_else(|e| e.into_inner());
            let _ = link.0.wait_at_most(Duration::from_secs(1)); // (if it is gone, so is the chat)
            let _ = link.0.send(&LockAsks::Watching(now), None);
        }
    }

    /// (No time at all would mean for ever.)
    fn left(until: Instant) -> Duration {
        until.saturating_duration_since(Instant::now()).max(Duration::from_millis(1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_change_of_the_session_is_a_reason() {
        let of = |locked, in_front| Session { locked, in_front };
        let mut seen = Seen::default();
        assert_eq!(seen.look(of(true, false)), None, "it was started like that");
        assert_eq!(seen.look(of(false, true)), None);
        assert_eq!(seen.look(of(true, true)), Some(Why::Desktop));
        assert_eq!(seen.look(of(true, true)), None, "it is known");
        assert_eq!(seen.look(of(false, true)), None);
        assert_eq!(seen.look(of(false, false)), Some(Why::Switched));
        assert_eq!(seen.look(of(true, false)), Some(Why::Desktop));
    }

    #[test]
    fn a_computer_that_slept_is_told_by_its_clocks() {
        let start = Clocks { asleep: Some(Duration::from_secs(50)), running: Instant::now(), wall: SystemTime::now() };
        let after = |ran: u64, asleep: Option<u64>, wall: u64| Clocks {
            asleep: asleep.map(Duration::from_secs),
            running: start.running + Duration::from_secs(ran),
            wall: start.wall + Duration::from_secs(wall),
        };
        assert!(!start.slept_until(&after(1, Some(50), 1)));
        assert!(!start.slept_until(&after(600, Some(50), 600)), "Chatty was held up, not the computer");
        assert!(start.slept_until(&after(1, Some(55), 6)));
        assert!(start.slept_until(&after(1, None, 3600)), "no count of the sleep");
        assert!(start.slept_until(&after(1, Some(50), 3600)), "a virtual machine that stood still");
        assert!(!start.slept_until(&after(1, Some(50), 3)), "the time was set right");
        let back = Clocks { wall: start.wall - Duration::from_secs(3600), ..after(1, Some(50), 1) };
        assert!(!start.slept_until(&back));
        let now = Clocks::now();
        std::thread::sleep(Duration::from_millis(50));
        assert!(!now.slept_until(&Clocks::now()));
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn an_answer_that_comes_too_late_is_not_taken_for_the_next() {
        let (ours, theirs) = crate::parts::channel::pair().unwrap();
        let key_holder = std::thread::spawn(move || {
            let asked = Mutex::new(Vec::new());
            let lock = |why| {
                asked.lock().unwrap().push(why);
                match why {
                    Why::Sleep => std::thread::sleep(Duration::from_millis(400)),
                    Why::Switched => return false,
                    _ => {}
                }
                true
            };
            let seen = Mutex::new(Vec::new());
            KeyHolder(theirs).answer(lock, |now| seen.lock().unwrap().push(now));
            (asked.into_inner().unwrap(), seen.into_inner().unwrap())
        });
        let asker = Asker::once_it_can_lock(ours).unwrap();
        asker.watching(Watching::All);
        let started = Instant::now();
        assert!(!asker.lock(Why::Sleep, Duration::from_millis(100)), "it did not wait for ever");
        assert!(started.elapsed() < Duration::from_millis(390), "{:?}", started.elapsed());
        assert!(!asker.lock(Why::Switched, Duration::from_secs(5)), "that was the answer to the one before");
        assert!(asker.lock(Why::Desktop, Duration::from_secs(5)));
        drop(asker);
        let (asked, seen) = key_holder.join().unwrap();
        assert_eq!(asked, [Why::Sleep, Why::Switched, Why::Desktop]);
        assert!(matches!(&seen[..], [Watching::All, Watching::Failed(_)]), "{seen:?}");
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn without_a_window_nobody_is_asked_to_lock() {
        let (ours, theirs) = crate::parts::channel::pair().unwrap();
        drop(theirs);
        assert!(Asker::once_it_can_lock(ours).is_none());
    }
}
