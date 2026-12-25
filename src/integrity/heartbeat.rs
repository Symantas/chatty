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

/// None until the watchdog is started, then whether that worked.
static STARTED: Mutex<Option<Result<(), String>>> = Mutex::new(None);
/// Whether it was started and that worked, without the lock.
static RUNS: AtomicBool = AtomicBool::new(false);
static UNSEEN: Unseen = Unseen::new();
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

/// How long Chatty has run without a look. Without a lock: a thread that is halted while
/// it holds one would halt whoever asks, too.
pub(super) struct Unseen {
    /// Milliseconds that count, since the last look.
    age: AtomicU64,
    /// When somebody last asked, in milliseconds since Chatty's first question.
    asked: AtomicU64,
}

impl Unseen {
    pub(super) const fn new() -> Self {
        Unseen { age: AtomicU64::new(0), asked: AtomicU64::new(0) }
    }

    pub(super) fn looked(&self) {
        self.age.store(0, Ordering::SeqCst);
    }

    /// The time without a look, `now` being the time since any fixed moment.
    pub(super) fn ask(&self, now: Duration) -> Duration {
        let now = now.as_millis() as u64;
        let since = now.saturating_sub(self.asked.fetch_max(now, Ordering::SeqCst)).min(COUNTED.as_millis() as u64);
        Duration::from_millis(self.age.fetch_add(since, Ordering::SeqCst) + since)
    }
}

/// Stop Chatty if its watchdog has not looked for too long. The chat calls this all the
/// time. Does nothing where no watchdog was started.
pub fn still_looking() {
    static FIRST: OnceLock<Instant> = OnceLock::new();
    if started() && !allow_debugging() {
        judge(UNSEEN.ask(FIRST.get_or_init(Instant::now).elapsed()));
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
    let recent = || lock(&LAST).is_some_and(|last| last.elapsed() < RECENT);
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
