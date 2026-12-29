// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What each part of Chatty may still ask of the system, once it has given up the rest for good.
//!
//! Someone who finds a mistake in Chatty's code, and gets their own code to run in it, can do what the
//! process can. So Chatty is several processes, and each keeps only what its work takes: the one that hears
//! from the network has no key and no file, and the one with your keys can't make a connection or start a
//! program. The system holds them to it: there is no way back, also for the process itself.
//!
//! - [`fix_code`] comes first, in each: no data ever becomes a program.
//! - [`enter`] takes the rest, as soon as a part has what it needs.
//!
//! # Linux
//!
//! Two layers, which cover for each other. A list of system calls (seccomp, `linux::calls`): one that isn't
//! on it ends the process. And of the files, only those named (Landlock, `linux::files`). Whatever a part was
//! handed open before, it keeps: see [`close_others`].
//!
//! # Windows
//!
//! See `windows`.

#[cfg(target_os = "linux")]
mod code;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
pub mod windows;

#[cfg(target_os = "linux")]
pub use code::{code_is_fixed, fix_code, Open};
#[cfg(target_os = "linux")]
pub(crate) use linux::only_our_filters;
#[cfg(target_os = "linux")]
pub use linux::{close_others, count_filters, limits_files};

use std::fmt;
use std::path::PathBuf;
use std::sync::Mutex;

/// The processes that a chat is made of.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Part {
    /// Starts the programs that Chatty needs, and opens connections and files for the others. No keys.
    Launcher,
    /// Your keys, your messages, and what you see of them. No network, no other programs, no files but Chatty's own.
    KeyHolder,
    /// What comes from the network, first. No keys and no files.
    Network,
    /// Reads and writes the files that you and your friends send. No keys, no network, no other files.
    Files,
    /// Chatty's own window: draws what it is sent, and hears what you type. Nothing else. Only on Windows so far.
    Window,
}

impl fmt::Display for Part {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Part::Launcher => "the part that starts programs",
            Part::KeyHolder => "the part with your keys",
            Part::Network => "the network part",
            Part::Files => "the part that handles files",
            Part::Window => "Chatty's window",
        })
    }
}

/// What a part may still reach. Each takes from it only what is meant for it: the key holder the Chatty
/// home, and the part for files the folder for received ones. Both have to be there already.
#[derive(Clone, Debug, Default)]
pub struct Allowed {
    pub home: Option<PathBuf>,
    pub downloads: Option<PathBuf>,
}

/// Limit this process to what `part` needs, for good, with all its threads. An error: it must not go on.
///
/// What it has open stays open. A kernel that can't limit files (Landlock) is no error: [`state`] names it.
pub fn enter(part: Part, allowed: &Allowed) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    return linux::enter(part, allowed).map_err(|why| format!("the system does not limit {part}: {why}"));
    #[cfg(windows)]
    return windows::enter(part, allowed).map_err(|why| format!("Windows does not limit {part}: {why}"));
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = allowed;
        Err(format!("Chatty can't limit {part} on this system"))
    }
}

/// The processes of this chat.
static PARTS: Mutex<Vec<(Part, u32)>> = Mutex::new(Vec::new());

/// Have [`state`] look at process `pid` too, which is `part` of this Chatty.
pub fn watch(part: Part, pid: u32) {
    let mut parts = PARTS.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    parts.retain(|(known, _)| *known != part);
    parts.push((part, pid));
    parts.sort_unstable();
}

/// How far the parts of this chat are limited.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    /// All of them, as the system itself says.
    Limited,
    /// Not all: which, or what is missing.
    Open(String),
    /// All, but one of them less than elsewhere, as this system can't do more: which, and what it may.
    Partly(String),
    /// What this system can't do.
    NotHere(String),
}

/// Ask the system how far the parts are limited. None: this Chatty is no chat, with one process only.
pub fn state() -> Option<State> {
    let parts = PARTS.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).clone();
    if parts.is_empty() {
        return None;
    }
    #[cfg(target_os = "linux")]
    return Some(linux::state(&parts));
    #[cfg(windows)]
    return Some(windows::state());
    #[cfg(not(any(target_os = "linux", windows)))]
    Some(State::NotHere("Chatty can't limit its parts on this system".into()))
}

/// Whether this system can limit which files a part opens, or why not.
#[cfg(not(target_os = "linux"))]
pub fn limits_files() -> Result<(), String> {
    #[cfg(windows)]
    return Err(windows::NOT_ALL.into());
    #[cfg(not(windows))]
    Err("Chatty can't limit its parts on this system".into())
}

/// Why `part` ended, if it was for something that it may not do. `signal`: the one that ended it.
#[cfg(target_os = "linux")]
pub fn overstepped(part: Part, signal: i32) -> Option<String> {
    (signal == libc::SIGSYS).then(|| {
        format!(
            "{part} asked the system for something that it never needs, so the system ended it. That is a mistake in Chatty, \
             or someone got their own code to run in it. Chatty stops"
        )
    })
}
