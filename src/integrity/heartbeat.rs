// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Whether the watchdog itself still runs.
//!
//! It counts each look it finishes. Before keys are unlocked, [`working`] asks
//! for a recent one, and a second thread stops Chatty once none come any more.

use super::*;
use std::sync::atomic::AtomicU64;
use std::time::Instant;

/// An unlock wants a look no older than this,
const RECENT: Duration = Duration::from_secs(10);
/// and waits this long for a new one: the computer may just have woken up.
const WAIT: Duration = Duration::from_secs(5);

/// How often the second thread looks for a new beat.
const TICK: Duration = Duration::from_secs(1);
/// After so many ticks without one, it looks for a debugger itself,
const SUSPICIOUS: u32 = 5;
/// and after so many it stops Chatty in any case. Ticks, not time: with Chatty
/// halted as a whole (Ctrl-Z, a computer asleep) neither thread counts.
const STOPPED: u32 = 30;

/// None until the watchdog is started, then whether that worked.
static STARTED: Mutex<Option<Result<(), String>>> = Mutex::new(None);
static BEATS: AtomicU64 = AtomicU64::new(0);
static LAST: Mutex<Option<Instant>> = Mutex::new(None);

pub(super) fn set(started: Result<(), String>) {
    *lock(&STARTED) = Some(started);
}

pub(super) fn started() -> bool {
    matches!(*lock(&STARTED), Some(Ok(())))
}

/// The watchdog finished a look.
pub(super) fn beat() {
    *lock(&LAST) = Some(Instant::now());
    BEATS.fetch_add(1, Ordering::SeqCst);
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
    std::thread::Builder::new().name("chatty-heartbeat".into()).spawn(|| listen(&BEATS, TICK)).map(drop)
}

/// Returns only while debugging is allowed: a breakpoint may halt the watchdog.
pub(super) fn listen(beats: &AtomicU64, tick: Duration) {
    if allow_debugging() {
        return;
    }
    let (mut before, mut missed) = (beats.load(Ordering::SeqCst), 0);
    loop {
        std::thread::sleep(tick);
        let now = beats.load(Ordering::SeqCst);
        missed = if now == before { missed + 1 } else { 0 };
        before = now;
        if missed >= SUSPICIOUS {
            if let Some(findings) = Findings::new(debuggers().into_iter().map(Finding::Debugger).collect()) {
                tamper(findings);
            }
        }
        if missed >= STOPPED {
            tamper(Finding::WatchdogStopped);
        }
    }
}
