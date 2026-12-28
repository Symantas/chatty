// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! A tiny logging facility: the relay reports what happens to whoever runs it.
//!
//! `chatty serve` prints the log with timestamps; a relay running inside a chat
//! shows only its warnings, as notices. A log is just a function, so each
//! relay can have its own.

use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::Arc;

use jiff::tz::TimeZone;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Debug,
    Info,
    Warning,
    Error,
}

/// Where log records go.
pub type Log = Arc<dyn Fn(Level, &str) + Send + Sync>;

/// Records waiting to be written, at most: past that they are dropped (and counted).
const BACKLOG: usize = 1024;

/// Records at `min` or above, on standard error, with the local time.
pub fn stderr(min: Level) -> Log {
    to_writer(min, std::io::stderr(), BACKLOG)
}

/// Records at `min` or above, written to `out` by a thread of their own.
///
/// Logging never waits for the terminal: a slow or stuck standard error (a
/// paused terminal, a full pipe) must not stall the relay's connections. At
/// most `backlog` records wait; more are dropped, and how many is written
/// with the next record that gets through.
fn to_writer(min: Level, out: impl Write + Send + 'static, backlog: usize) -> Log {
    let (send, receive) = mpsc::sync_channel::<String>(backlog);
    let dropped = Arc::new(AtomicUsize::new(0));
    let counted = dropped.clone();
    let mut out = out;
    let writer = std::thread::Builder::new().name("relay log".into()).spawn(move || {
        for record in receive {
            let lost = counted.swap(0, Ordering::SeqCst);
            if lost > 0 {
                let _ = writeln!(out, "{} ({lost} log record(s) dropped: the log was written too slowly)", now());
            }
            let _ = writeln!(out, "{record}");
            let _ = out.flush();
        }
    });
    if writer.is_err() {
        // No thread to write with: drop everything rather than block.
        return silent();
    }
    Arc::new(move |level, text| {
        if level >= min {
            // One record, one line, nothing a terminal would act on: records quote
            // what strangers' connections did (errors from TLS and the network).
            let record = format!("{} {}", now(), crate::protocol::printable(text, 2000));
            if send.try_send(record).is_err() {
                dropped.fetch_add(1, Ordering::SeqCst);
            }
        }
    })
}

fn now() -> String {
    local_time().strftime("%Y-%m-%d %H:%M:%S,%3f").to_string()
}

/// The time where this computer is.
pub fn local_time() -> jiff::ZonedDateTime {
    jiff::ZonedDateTime::now().with_time_zone(time_zone(TimeZone::try_system()))
}

/// The time that was so many seconds after 1970 began, to the minute, where this computer is. None: there is no such time.
pub fn local_time_of(seconds: i64) -> Option<String> {
    let time = jiff::Timestamp::from_second(seconds).ok()?;
    Some(time.to_zoned_datetime(time_zone(TimeZone::try_system())).strftime("%Y-%m-%d at %H:%M").to_string())
}

/// Other programs read more forms of TZ than jiff does ("CET-1CEST", on Windows).
/// With one of those, it is the time zone set for the whole computer that counts.
fn time_zone(from_tz: Result<TimeZone, jiff::Error>) -> TimeZone {
    from_tz.or_else(|_| TimeZone::try_system_with_tz_env(None)).unwrap_or(TimeZone::UTC)
}

/// No log at all.
pub fn silent() -> Log {
    Arc::new(|_, _| {})
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Condvar, Mutex};
    use std::time::{Duration, Instant};

    /// Output that blocks every write until opened, then keeps what is written.
    #[derive(Clone, Default)]
    struct Gate {
        state: Arc<(Mutex<(bool, Vec<u8>)>, Condvar)>,
    }

    impl Gate {
        fn open(&self) {
            self.state.0.lock().unwrap().0 = true;
            self.state.1.notify_all();
        }

        fn text(&self) -> String {
            String::from_utf8(self.state.0.lock().unwrap().1.clone()).unwrap()
        }
    }

    impl Write for Gate {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            let (lock, opened) = &*self.state;
            let mut state = opened.wait_while(lock.lock().unwrap(), |s| !s.0).unwrap();
            state.1.extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_stuck_output_never_blocks_logging_and_drops_are_counted() {
        let gate = Gate::default();
        let log = to_writer(Level::Info, gate.clone(), 10);
        let started = Instant::now();
        // Far more than wait at most. Not so many that the time it takes tells how busy the computer is.
        for i in 0..1_000 {
            log(Level::Warning, &format!("record {i}"));
        }
        log(Level::Debug, "below the level");
        assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
        gate.open();
        let until = |text: &str| {
            let deadline = Instant::now() + Duration::from_secs(5);
            while !gate.text().contains(text) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
        };
        until("dropped"); // the backlog is written
        std::thread::sleep(Duration::from_millis(50));
        log(Level::Error, "after\u{1b}[2J");
        until("after");
        let text = gate.text();
        assert!(text.contains("record 0\n"), "{text}");
        assert!(text.contains("log record(s) dropped"), "{text}");
        assert!(!text.contains("below the level") && !text.contains('\u{1b}'));
        assert!(text.lines().count() < 20, "{text}");
    }

    #[test]
    fn a_time_zone_that_only_other_programs_read_does_not_change_the_time() {
        let with_tz = |tz: Option<&[u8]>| time_zone(TimeZone::try_system_with_tz_env(tz));
        assert_eq!(with_tz(Some(b"CET-1CEST")), with_tz(None));
        assert_eq!(with_tz(Some(b"Europe/Vilnius")).iana_name(), Some("Europe/Vilnius"));
    }
}
