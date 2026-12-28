// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Whether the watchdog itself still runs.
//!
//! Before keys are unlocked, [`working`] asks for a recent look. After that, a second
//! thread and the chat itself ([`still_looking`]) measure by the clock how long there was
//! none, and stop Chatty once that is too long. Whoever starves or halts the watchdog and
//! the second thread has not halted the chat: and a chat that is halted too shows nothing.

use super::*;
use std::sync::atomic::AtomicU64;
use std::sync::OnceLock;
use std::time::Instant;

/// An unlock wants a look no older than this,
const RECENT: Duration = Duration::from_secs(10);
/// and waits this long for a new one: the computer may just have woken up.
const WAIT: Duration = Duration::from_secs(5);

/// How often the second thread asks how long ago the last look was.
const TICK: Duration = Duration::from_secs(1);
/// After so long without one, it looks for a debugger itself,
const SUSPICIOUS: Duration = Duration::from_secs(5);
/// and after so long it stops Chatty in any case.
const STOPPED: Duration = Duration::from_secs(30);
/// Between two questions, no more than this counts. If nobody asked for longer, Chatty was
/// halted as a whole (Ctrl-Z, a computer asleep), and nobody could look.
const COUNTED: Duration = Duration::from_secs(5);

/// Looks no further apart than this come on time, also on a busy computer.
const ON_TIME: Duration = Duration::from_secs(5);
/// What longer waits took beyond that is added up. Together it may be this much, or somebody who halts the
/// watchdog again and again, each time for a little less than [`STOPPED`], would hardly be seen.
const ALLOWANCE: Duration = Duration::from_secs(60);
/// While looks come on time, one second in so many is given back.
const GIVEN_BACK: u64 = 10;

/// None until the watchdog is started, then whether that worked.
static STARTED: Mutex<Option<Result<(), String>>> = Mutex::new(None);
/// Whether it was started and that worked, without the lock.
static RUNS: AtomicBool = AtomicBool::new(false);
static UNSEEN: Unseen = Unseen::new();
/// The same for the look at other programs, where another part does it.
static OTHERS_UNSEEN: Unseen = Unseen::new();
static LAST_OF_OTHERS: Mutex<Option<Instant>> = Mutex::new(None);
static LAST: Mutex<Option<Instant>> = Mutex::new(None);

pub(super) fn set(started: Result<(), String>) {
    RUNS.store(started.is_ok(), Ordering::SeqCst);
    *lock(&STARTED) = Some(started);
}

pub(super) fn started() -> bool {
    RUNS.load(Ordering::SeqCst)
}

/// The watchdog finished a look.
pub(super) fn beat() {
    *lock(&LAST) = Some(Instant::now());
    UNSEEN.looked();
}

/// Another part of Chatty finished a look at the other programs.
#[cfg(any(target_os = "linux", windows))]
pub(super) fn others_seen() {
    *lock(&LAST_OF_OTHERS) = Some(Instant::now());
    OTHERS_UNSEEN.looked();
}

/// How long Chatty has run without a look. Without a lock: a thread that is halted while
/// it holds one would halt whoever asks, too.
pub(super) struct Unseen {
    /// Milliseconds that count, since the last look.
    age: AtomicU64,
    /// How many of those passed while nobody asked, so that Chatty was halted as a whole.
    halted: AtomicU64,
    /// Milliseconds of [`ALLOWANCE`] that are used up.
    used: AtomicU64,
    /// When somebody last asked, in milliseconds since Chatty's first question.
    asked: AtomicU64,
}

impl Unseen {
    pub(super) const fn new() -> Self {
        Unseen { age: AtomicU64::new(0), halted: AtomicU64::new(0), used: AtomicU64::new(0), asked: AtomicU64::new(0) }
    }

    pub(super) fn looked(&self) {
        let waited = self.age.swap(0, Ordering::SeqCst).saturating_sub(self.halted.swap(0, Ordering::SeqCst));
        let used = self.used.load(Ordering::SeqCst);
        let used = match late(waited) {
            0 => used.saturating_sub(waited / GIVEN_BACK),
            late => used + late,
        };
        self.used.store(used, Ordering::SeqCst); // (one thread looks)
    }

    /// The time without a look, `now` being the time since any fixed moment. At least [`STOPPED`] once the waits
    /// of late have used up what they may take together.
    pub(super) fn ask(&self, now: Duration) -> Duration {
        let now = now.as_millis() as u64;
        let (since, most) = (now.saturating_sub(self.asked.fetch_max(now, Ordering::SeqCst)), COUNTED.as_millis() as u64);
        if since > most {
            self.halted.fetch_add(most, Ordering::SeqCst);
        }
        let since = since.min(most);
        let age = self.age.fetch_add(since, Ordering::SeqCst) + since;
        let waited = age.saturating_sub(self.halted.load(Ordering::SeqCst));
        let together = self.used.load(Ordering::SeqCst) + late(waited);
        let age = Duration::from_millis(age);
        if Duration::from_millis(together) >= ALLOWANCE {
            age.max(STOPPED)
        } else {
            age
        }
    }
}

/// How much longer than [`ON_TIME`] a wait took, in milliseconds.
fn late(waited: u64) -> u64 {
    waited.saturating_sub(ON_TIME.as_millis() as u64)
}

/// Stop Chatty if its watchdog has not looked for too long. The chat calls this all the
/// time. Does nothing where no watchdog was started.
pub fn still_looking() {
    static FIRST: OnceLock<Instant> = OnceLock::new();
    if started() && !allow_debugging() {
        let now = FIRST.get_or_init(Instant::now).elapsed();
        judge(UNSEEN.ask(now));
        if elsewhere::looks() {
            judge(OTHERS_UNSEEN.ask(now));
        }
    }
}

pub(super) fn judge(unseen: Duration) {
    if unseen >= SUSPICIOUS {
        if let Some(findings) = Findings::new(debuggers().into_iter().map(Finding::Debugger).collect()) {
            tamper(findings);
        }
    }
    if unseen >= STOPPED {
        tamper(Finding::WatchdogStopped);
    }
}

/// Whether the watchdog works, or why not. May wait a few seconds for its next look.
pub fn working() -> Result<(), String> {
    match &*lock(&STARTED) {
        Some(started) => started.clone()?,
        None => return Err("it was not started".into()),
    }
    let fresh = |last: &Mutex<Option<Instant>>| lock(last).is_some_and(|last| last.elapsed() < RECENT);
    let recent = || fresh(&LAST) && (!elsewhere::looks() || fresh(&LAST_OF_OTHERS));
    let asked = Instant::now();
    while !recent() {
        if asked.elapsed() > WAIT {
            return Err("it has stopped looking".into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}

/// Start the second thread.
pub(super) fn watch() -> std::io::Result<()> {
    std::thread::Builder::new()
        .name("chatty-heartbeat".into())
        .spawn(|| loop {
            std::thread::sleep(TICK);
            still_looking();
        })
        .map(drop)
}
