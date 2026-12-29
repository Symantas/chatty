// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Every protection of Chatty in one list, and whether it is on: for the line in the chat ("Protection:
//! full", or what is missing and why) and for `chatty guard`. A layer that could not start is named
//! here, in plain words. Each is asked anew, where it can be from the system itself: not whether
//! Chatty once turned it on.

use std::fmt;

use crate::keystore::{KeyStore, Protection};
use crate::{guard, hardening, hardware, integrity, lockdown, locked, sandbox, starter, tor, tor_bundle, triggers, vault};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    On,
    /// Off, or not working: why, and what turns it on if anything does.
    Missing(String),
    /// On, as far as this computer can: what it leaves open.
    Partly(String),
    /// Nothing that this computer (or this way of running Chatty) can have: why.
    NotHere(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layer {
    pub name: &'static str,
    pub state: State,
}

impl fmt::Display for Layer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.state {
            State::On => write!(f, "{}: on", self.name),
            State::Missing(why) => write!(f, "{}: MISSING, {why}", self.name),
            State::Partly(why) => write!(f, "{}: on, but {why}", self.name),
            State::NotHere(why) => write!(f, "{}: not here, {why}", self.name),
        }
    }
}

/// Where this Chatty shows its chats, which some layers need.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shown {
    /// The full-screen window.
    Window,
    /// Plain lines, at a terminal.
    Lines,
    /// No chat: a command, or a script that reads what Chatty prints.
    Nowhere,
}

const ON: &str = "to turn it on: chatty guard on";

const LOCKS_WITH: &str = "lock when the computer sleeps or is locked";

fn on_or(on: bool, why: &str) -> State {
    if on {
        State::On
    } else {
        State::Missing(why.into())
    }
}

/// The layers that [`all`] leaves out until then.
pub const ONCE_UNLOCKED: &str =
    "look at devices, rollback protection, cover, lock when away, clearing what you read, Chatty's own Tor, closed Tor memory";

/// All layers. Those that your signed store tells of only once it is unlocked.
pub fn all(store: &KeyStore, shown: Shown) -> Vec<Layer> {
    let mut layers = vec![
        Layer { name: "locked program", state: program() },
        Layer { name: "kernel guard", state: kernel_guard(guard::status(), guard::unsupported_reason()) },
        Layer { name: "closed memory", state: hardening::closed().map_or_else(State::Missing, |()| State::On) },
        Layer { name: "watchdog", state: watchdog() },
        Layer { name: "look for spy tools", state: on_or(integrity::watching_others(), ON) },
        Layer { name: "guarded keys", state: keys() },
        Layer { name: "key tied to this computer", state: tied(store) },
    ];
    #[cfg(target_os = "linux")]
    {
        layers.insert(6, Layer { name: "hidden keys", state: hidden() });
        layers.insert(3, Layer { name: "fixed code", state: fixed_code() });
    }
    if let Some(closed) = starter::closed_from_start() {
        layers.insert(3, Layer { name: "closed from the start", state: closed.map_or_else(State::Missing, |()| State::On) });
    }
    layers.extend(sandbox(sandbox::state(), shown, sandbox::limits_files()).map(|state| Layer { name: "sandbox", state }));
    layers.push(Layer { name: LOCKS_WITH, state: locks_with_the_computer(shown) });
    let Ok(chosen) = store.protection() else { return layers };
    let devices = if hardware::supported() {
        on_or(hardware::watching(), ON)
    } else {
        State::NotHere("Chatty can't see this system's devices".into())
    };
    layers.push(Layer { name: "look at devices", state: devices });
    layers.push(Layer { name: "rollback protection", state: rollback(store, chosen) });
    layers.extend(window(chosen, shown));
    if let Some(tor) = tor_bundle::used() {
        layers.push(Layer { name: "Chatty's own Tor", state: on_or(tor.own, &format!("it uses {}", tor.path.display())) });
    }
    if let Some(memory) = tor::memory() {
        layers.push(Layer { name: "closed Tor memory", state: tors_memory(memory) });
    }
    layers
}

/// What is not on, and could be.
pub fn missing(store: &KeyStore) -> Vec<Layer> {
    all(store, Shown::Nowhere).into_iter().filter(|layer| matches!(layer.state, State::Missing(_))).collect()
}

/// One line on how protected this Chatty is.
pub fn line(layers: &[Layer]) -> String {
    let missing: Vec<String> = layers
        .iter()
        .filter_map(|layer| match &layer.state {
            State::Missing(why) => Some(format!("{} ({why})", layer.name)),
            _ => None,
        })
        .collect();
    if !missing.is_empty() {
        return format!("Protection: NOT full. Missing: {}. All of it: chatty guard", missing.join("; "));
    }
    let not_here: Vec<&str> = layers.iter().filter(|layer| matches!(layer.state, State::NotHere(_))).map(|layer| layer.name).collect();
    let partly: Vec<&str> = layers.iter().filter(|layer| matches!(layer.state, State::Partly(_))).map(|layer| layer.name).collect();
    if not_here.is_empty() && partly.is_empty() {
        return "Protection: full".into();
    }
    let has_no = if not_here.is_empty() { String::new() } else { format!(" It has no {}.", not_here.join(", no ")) };
    let weaker = if partly.is_empty() { String::new() } else { format!(" Weaker here: {}.", partly.join(", ")) };
    format!("Protection: full, as far as this computer can.{has_no}{weaker} Why: chatty guard")
}

#[cfg(target_os = "linux")]
fn fixed_code() -> State {
    use crate::sandbox::{code_is_fixed, Open};
    match code_is_fixed() {
        Ok(()) => State::On,
        Err(Open::TooOld(why)) => State::NotHere(why.into()),
        Err(Open::Failed(why)) => State::Missing(why),
    }
}

fn program() -> State {
    if lockdown::running_locked() {
        return locked_program();
    }
    match lockdown::locked() {
        Some(locked) => State::Missing(format!(
            "this is another copy than the locked one, {}: other programs of yours can replace it, and get in as it starts",
            locked.display()
        )),
        None => State::Missing(format!("other programs of yours can replace it, and get in as it starts; {ON}")),
    }
}

/// Whether the locked program, which is this one, was closed to your other programs from its first instruction.
fn locked_program() -> State {
    #[cfg(target_os = "linux")]
    {
        if let Err(why) = lockdown::program().map_or(Ok(()), |program| lockdown::sums::check(&program)) {
            return State::Missing(format!("{why}; to correct that: chatty guard lock"));
        }
        // (Root can read every program, and so can what runs as root.)
        if hardening::euid() != 0 && !lockdown::sums::born_closed() {
            return State::Missing("your other programs could get in as this one started: close Chatty and open it again".into());
        }
    }
    State::On
}

fn kernel_guard(status: guard::Status, unsupported: Option<String>) -> State {
    match (status, unsupported) {
        (guard::Status::Protected, _) => State::On,
        (_, Some(why)) => State::NotHere(why),
        (guard::Status::Off, None) => State::Missing(ON.into()),
        (guard::Status::Unsupported, None) => State::NotHere("this system cannot run it".into()),
        (status, None) => State::Missing(status.to_string()),
    }
}

/// Whether each part of this chat may only do what it needs. What is no chat has one process, and no such
/// limits: it says only if this system couldn't limit all that a chat has.
fn sandbox(parts: Option<sandbox::State>, shown: Shown, files: Result<(), String>) -> Option<State> {
    match (parts, files) {
        (Some(sandbox::State::Limited), _) => Some(State::On),
        (Some(sandbox::State::Open(why)), _) => Some(State::Missing(why)),
        (Some(sandbox::State::Partly(why)), _) => Some(State::Partly(why)),
        (Some(sandbox::State::NotHere(why)), _) => Some(State::NotHere(why)),
        (None, Err(why)) if cfg!(windows) => Some(State::Partly(why)),
        (None, Err(why)) => Some(State::NotHere(why)),
        (None, Ok(())) if shown == Shown::Nowhere => None,
        (None, Ok(())) => Some(State::Missing("this chat is one process, which may do all that you may".into())),
    }
}

fn tors_memory(memory: tor::Memory) -> State {
    match memory {
        tor::Memory::Closed => State::On,
        tor::Memory::Open(why) => State::Missing(format!("other programs of yours can read who your friends are there: {why}")),
        tor::Memory::NotHere(why) => State::NotHere(why),
    }
}

fn watchdog() -> State {
    if integrity::allow_debugging() {
        return State::Missing("this Chatty was built for debugging, and that is allowed".into());
    }
    integrity::working().map_or_else(State::Missing, |()| State::On)
}

fn keys() -> State {
    if !locked::guarded() {
        return State::NotHere("this system has no page protection for them".into());
    }
    locked::swap_risk().map_or(State::On, State::Missing)
}

/// Whether the keys are out of reach even for a program that opened Chatty's memory as it started.
#[cfg(target_os = "linux")]
fn hidden() -> State {
    match locked::hidden() {
        Some(hidden) => hidden.map_or_else(State::Missing, |()| State::On),
        None => State::NotHere("this kernel has no memory that it can't read itself (memfd_secret)".into()),
    }
}

fn tied(store: &KeyStore) -> State {
    match store.is_tied() {
        Ok(true) => State::On,
        Ok(false) if store.can_tie() => State::Missing("your passphrase alone opens it; to tie it: chatty recovery-code".into()),
        Ok(false) => State::Missing(no_keyring(false).into()),
        Err(_) => State::NotHere("you have no key yet".into()),
    }
}

fn rollback(store: &KeyStore, chosen: Protection) -> State {
    on_or(store.rollback_protected(), no_keyring(chosen.keyring))
}

/// Why no keyring is used. `before`: there was one.
pub fn no_keyring(before: bool) -> &'static str {
    if vault::keyring_off() {
        "the variable CHATTY_NO_KEYRING turned the OS keyring off"
    } else if before {
        "no OS keyring found, though there was one before: if you changed nothing, another program may hide it"
    } else {
        "no OS keyring found"
    }
}

/// What the chat window does by itself, as you chose.
fn window(chosen: Protection, shown: Shown) -> Vec<Layer> {
    let window = |on: bool, how: &str| match shown {
        Shown::Window | Shown::Nowhere => on_or(on, how),
        Shown::Lines => State::Missing(ONLY_THE_WINDOW.into()),
    };
    vec![
        Layer { name: "cover", state: window(chosen.cover, "you turned it off; to turn it on: chatty guard cover on") },
        Layer {
            name: "lock when away",
            state: window(chosen.lock_after > 0, "you turned it off; to turn it on: chatty guard lock-after 10"),
        },
        Layer {
            name: "clearing what you read",
            state: window(chosen.clear_after > 0, "you turned it off; to turn it on: chatty guard clear-after 60"),
        },
    ]
}

/// Whether Chatty hears that the computer sleeps, that you lock it, or that another user is in front.
fn locks_with_the_computer(shown: Shown) -> State {
    // (The key holder of a chat could not ask, and one without a window has nothing to lock.)
    #[cfg(any(target_os = "linux", windows))]
    let shown = match shown {
        Shown::Nowhere if crate::parts::launcher::does_the_rest().is_some() => Shown::Lines,
        shown => shown,
    };
    let watching = match shown {
        Shown::Window => triggers::watching(),
        Shown::Nowhere => triggers::could_watch(),
        Shown::Lines => return State::Missing(ONLY_THE_WINDOW.into()),
    };
    match watching {
        triggers::Watching::All => State::On,
        triggers::Watching::NotHere(why) => State::NotHere(why),
        triggers::Watching::Failed(why) => State::Missing(why),
    }
}

const ONLY_THE_WINDOW: &str = "only the full-screen window does that, and this terminal shows plain lines (its TERM, or --simple)";

#[cfg(test)]
mod tests {
    use super::*;

    fn layer(name: &'static str, state: State) -> Layer {
        Layer { name, state }
    }

    #[test]
    fn the_line_names_every_missing_layer_and_only_says_full_without_one() {
        let on = layer("watchdog", State::On);
        assert_eq!(line(std::slice::from_ref(&on)), "Protection: full");
        let guard = layer("kernel guard", State::NotHere("no BPF".into()));
        let here = line(&[on.clone(), guard.clone()]);
        assert!(here.starts_with("Protection: full, as far as this computer can. It has no kernel guard"), "{here}");
        let missing =
            line(&[on, guard, layer("cover", State::Missing("off".into())), layer("locked program", State::Missing("open".into()))]);
        assert!(missing.starts_with("Protection: NOT full") && missing.contains("cover (off); locked program (open)"), "{missing}");
    }

    #[test]
    fn a_kernel_guard_that_does_not_guard_this_chatty_is_not_on() {
        use guard::Status::*;
        assert_eq!(kernel_guard(Protected, None), State::On);
        for status in [Watched, Unconfirmed, NotThisBinary, Off] {
            assert!(matches!(kernel_guard(status, None), State::Missing(_)), "{status:?}");
        }
        assert!(matches!(kernel_guard(Off, Some("no".into())), State::NotHere(_)));
    }

    #[test]
    fn a_chat_without_its_limits_says_so() {
        use sandbox::State::*;
        let of = |parts, shown| sandbox(parts, shown, Ok(()));
        assert_eq!(of(Some(Limited), Shown::Window), Some(State::On));
        assert!(matches!(of(Some(Open("x".into())), Shown::Window), Some(State::Missing(_))));
        assert!(matches!(of(None, Shown::Lines), Some(State::Missing(_))));
        assert_eq!(of(None, Shown::Nowhere), None, "a command is no chat");
        let old = if cfg!(windows) { State::Partly("old".into()) } else { State::NotHere("old".into()) };
        assert_eq!(sandbox(None, Shown::Nowhere, Err("old".into())), Some(old));
        let partly = sandbox(Some(sandbox::State::Partly("one part can more".into())), Shown::Window, Ok(())).unwrap();
        let line = line(&[Layer { name: "sandbox", state: partly.clone() }]);
        assert!(line.contains("Weaker here: sandbox") && !line.contains("no sandbox"), "{line}");
        assert_eq!(Layer { name: "sandbox", state: partly }.to_string(), "sandbox: on, but one part can more");
    }

    #[test]
    fn what_the_window_does_is_missing_without_one_or_turned_off() {
        let missing = |chosen, shown| window(chosen, shown).iter().filter(|l| matches!(l.state, State::Missing(_))).count();
        let usual = Protection::default();
        assert_eq!(missing(usual, Shown::Window), 0);
        assert_eq!(missing(usual, Shown::Lines), 3);
        assert_eq!(missing(Protection { cover: false, lock_after: 0, ..usual }, Shown::Window), 2);
    }
}
