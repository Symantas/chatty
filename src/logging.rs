// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! A tiny logging facility: the relay reports what happens to whoever runs it.
//!
//! `chatty serve` prints the log with timestamps; a relay running inside a chat
//! shows only its warnings, as notices. A log is just a function, so each
//! relay can have its own.

use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Debug,
    Info,
    Warning,
    Error,
}

/// Where log records go.
pub type Log = Arc<dyn Fn(Level, &str) + Send + Sync>;

/// Records at `min` or above, on standard error, with the local time.
pub fn stderr(min: Level) -> Log {
    Arc::new(move |level, text| {
        if level >= min {
            // One record, one line, nothing a terminal would act on: records quote
            // what strangers' connections did (errors from TLS and the network).
            let text = crate::protocol::printable(text, 2000);
            eprintln!("{} {text}", chrono::Local::now().format("%Y-%m-%d %H:%M:%S,%3f"));
        }
    })
}

/// No log at all.
pub fn silent() -> Log {
    Arc::new(|_, _| {})
}
